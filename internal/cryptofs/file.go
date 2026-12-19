package cryptofs

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

// maxDirtyChunks bounds the plaintext held in memory per open file before
// it is encrypted and written out (64 x 32 KiB = 2 MiB).
const maxDirtyChunks = 64

// openFile is the shared state of one ciphertext file while any handle has
// it open, so all handles see the same data and size.
//
// Writes change whole 32 KiB chunks in memory ("dirty" chunks) and flush
// re-encrypts them with fresh nonces and writes them in place. Plaintext
// never touches the disk.
type openFile struct {
	fs *FS
	// path and refs are guarded by fs.mu (path changes on rename).
	path string
	refs int

	mu       sync.Mutex
	f        cipherFile
	writable bool // f is open O_RDWR
	name     string
	header   *vault.FileHeader
	size     int64 // cleartext size, authoritative while open
	diskSize int64 // cleartext size of what is on disk
	dirty    map[int64][]byte
	cacheIdx int64 // chunk held in cache, -1 if none
	cache    []byte
	chunkBuf []byte
	closed   bool
}

// cipherFile is what an open file needs from its ciphertext file. It is an
// *os.File, except in tests that simulate a storage failure.
type cipherFile interface {
	io.ReaderAt
	io.WriterAt
	io.Writer
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Sync() error
	Close() error
	Name() string
	Fd() uintptr
}

// openCipherFile opens ciphertext files; tests replace it.
var openCipherFile = func(name string, flag int, perm os.FileMode) (cipherFile, error) {
	f, err := os.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err // not a typed nil inside the interface
	}
	return f, nil
}

// File is one open handle. It is safe for concurrent use.
type File struct {
	of       *openFile
	writable bool

	mu     sync.Mutex
	closed bool
}

func (f *FS) newOpenFile(path, name string, fh cipherFile, writable bool, h *vault.FileHeader, size int64) *openFile {
	return &openFile{
		fs: f, path: path, name: name, f: fh, writable: writable, header: h,
		size: size, diskSize: size, dirty: map[int64][]byte{}, cacheIdx: -1,
		chunkBuf: make([]byte, vault.CiphertextChunkSize(f.v.Content)),
	}
}

// open returns a handle on an existing file, sharing state with other
// handles on it. Caller holds closeMu (enter).
func (f *FS) open(e Entry, writable bool) (*File, error) {
	if err := f.resolveKind(&e); err != nil {
		return nil, err
	}
	if e.Kind != KindFile {
		return nil, fmt.Errorf("%s: %w", e.Name, errIsDir(e.Kind))
	}
	if writable && f.readOnly {
		return nil, ErrReadOnly
	}
	path := e.contentPath()

	f.mu.Lock()
	defer f.mu.Unlock()
	of := f.openFiles[path]
	if of == nil {
		var err error
		if of, err = f.loadOpenFile(path, e.Name, writable); err != nil {
			return nil, err
		}
		f.openFiles[path] = of
	} else if writable {
		if err := of.makeWritable(); err != nil {
			return nil, err
		}
	}
	of.refs++
	return &File{of: of, writable: writable}, nil
}

func (f *FS) loadOpenFile(path, name string, writable bool) (*openFile, error) {
	flag := os.O_RDONLY
	if writable {
		flag = os.O_RDWR
	}
	fh, err := openCipherFile(path, flag, 0)
	if err != nil {
		return nil, err
	}
	c := f.v.Content
	st, err := fh.Stat()
	if err == nil {
		var size int64
		if size, err = vault.CleartextSize(c, st.Size()); err == nil {
			hdr := make([]byte, c.HeaderSize())
			if _, err = fh.ReadAt(hdr, 0); err == nil {
				var h *vault.FileHeader
				if h, err = c.DecryptHeader(hdr); err == nil {
					return f.newOpenFile(path, name, fh, writable, h, size), nil
				}
			}
		}
	}
	fh.Close()
	return nil, fmt.Errorf("%s: %w", name, err)
}

// createFile writes a new, empty encrypted file at path and opens it for
// writing. Caller holds closeMu and nsMu.
func (f *FS) createFile(path, name string) (*File, error) {
	c := f.v.Content
	h, err := c.NewHeader()
	if err != nil {
		return nil, err
	}
	hdr, err := c.EncryptHeader(h)
	if err != nil {
		h.Destroy()
		return nil, err
	}
	fh, err := openCipherFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		h.Destroy()
		return nil, err
	}
	if _, err := fh.Write(hdr); err != nil {
		fh.Close()
		os.Remove(path)
		h.Destroy()
		return nil, err
	}
	of := f.newOpenFile(path, name, fh, true, h, 0)
	of.refs = 1
	f.mu.Lock()
	f.openFiles[path] = of
	f.mu.Unlock()
	return &File{of: of, writable: true}, nil
}

// makeWritable reopens the descriptor read-write if it was read-only.
func (of *openFile) makeWritable() error {
	of.mu.Lock()
	defer of.mu.Unlock()
	if of.writable {
		return nil
	}
	fh, err := openCipherFile(of.f.Name(), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	of.f.Close()
	of.f, of.writable = fh, true
	return nil
}

// Size is the current cleartext size, including unflushed writes.
func (fl *File) Size() int64 {
	fl.of.mu.Lock()
	defer fl.of.mu.Unlock()
	return fl.of.size
}

// Stat returns metadata for this open file. It uses the open descriptor, not
// the ciphertext path, so it still works after the file is renamed over or
// unlinked.
func (fl *File) Stat() (Info, error) {
	if err := fl.begin(false); err != nil {
		return Info{}, err
	}
	defer fl.of.fs.leave()
	of := fl.of
	of.mu.Lock()
	defer of.mu.Unlock()
	if of.closed {
		return Info{}, os.ErrClosed
	}
	st, err := of.f.Stat()
	if err != nil {
		return Info{}, err
	}
	return Info{Kind: KindFile, Size: of.size, ModTime: st.ModTime()}, nil
}

// SetModTime sets the modification time on the open file descriptor, so it
// works even if the ciphertext path no longer refers to this file.
func (fl *File) SetModTime(t time.Time) error {
	if err := fl.begin(false); err != nil {
		return err
	}
	defer fl.of.fs.leave()
	of := fl.of
	if of.fs.readOnly {
		return ErrReadOnly
	}
	of.mu.Lock()
	defer of.mu.Unlock()
	if of.closed {
		return os.ErrClosed
	}
	tv := []syscall.Timeval{syscall.NsecToTimeval(t.UnixNano()), syscall.NsecToTimeval(t.UnixNano())}
	return syscall.Futimes(int(of.f.Fd()), tv)
}

func (fl *File) begin(write bool) error {
	if err := fl.of.fs.enter(); err != nil {
		return err
	}
	fl.mu.Lock()
	closed := fl.closed
	fl.mu.Unlock()
	if closed {
		fl.of.fs.leave()
		return os.ErrClosed
	}
	if write && !fl.writable {
		fl.of.fs.leave()
		return errors.New("file not opened for writing")
	}
	return nil
}

func (fl *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if err := fl.begin(false); err != nil {
		return 0, err
	}
	defer fl.of.fs.leave()
	of := fl.of
	of.mu.Lock()
	defer of.mu.Unlock()
	n := 0
	for n < len(p) && off < of.size {
		idx := off / vault.CleartextChunkSize
		chunk, err := of.chunk(idx)
		if err != nil {
			return n, err
		}
		in := int(off - idx*vault.CleartextChunkSize)
		if in >= len(chunk) {
			break
		}
		c := copy(p[n:], chunk[in:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// WriteAt writes cleartext bytes. Data is encrypted and written to disk on
// Flush, Sync, Close, or when enough is buffered.
func (fl *File) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if int64(len(p)) > math.MaxInt64-off {
		return 0, errors.New("write offset out of range")
	}
	if err := fl.begin(true); err != nil {
		return 0, err
	}
	defer fl.of.fs.leave()
	if len(p) == 0 {
		return 0, nil
	}
	of := fl.of
	of.mu.Lock()
	defer of.mu.Unlock()
	if off > of.size {
		if err := of.fill(of.size, off, nil); err != nil {
			return 0, err
		}
	}
	if err := of.fill(off, off+int64(len(p)), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Truncate changes the cleartext size and writes the result to disk.
func (fl *File) Truncate(size int64) error {
	if size < 0 {
		return errors.New("negative size")
	}
	if err := fl.begin(true); err != nil {
		return err
	}
	defer fl.of.fs.leave()
	of := fl.of
	of.mu.Lock()
	defer of.mu.Unlock()
	switch {
	case size > of.size:
		if err := of.fill(of.size, size, nil); err != nil {
			return err
		}
	case size < of.size:
		for idx, buf := range of.dirty {
			if idx*vault.CleartextChunkSize >= size {
				clear(buf)
				delete(of.dirty, idx)
			}
		}
		if rem := size % vault.CleartextChunkSize; rem != 0 {
			idx := size / vault.CleartextChunkSize
			buf, err := of.chunkForWrite(idx)
			if err != nil {
				return err
			}
			clear(buf[rem:])
			of.dirty[idx] = buf[:rem]
		}
		of.invalidateCache()
		of.size = size
	}
	return of.flush()
}

// Flush encrypts and writes buffered changes (called on every close(2)).
func (fl *File) Flush() error {
	if err := fl.begin(false); err != nil {
		return err
	}
	defer fl.of.fs.leave()
	fl.of.mu.Lock()
	defer fl.of.mu.Unlock()
	return fl.of.flush()
}

// Sync flushes and asks the storage to persist the data (fsync).
func (fl *File) Sync() error {
	if err := fl.begin(false); err != nil {
		return err
	}
	defer fl.of.fs.leave()
	fl.of.mu.Lock()
	defer fl.of.mu.Unlock()
	if err := fl.of.flush(); err != nil {
		return err
	}
	if fl.of.writable {
		return fl.of.f.Sync()
	}
	return nil
}

// Close flushes, releases the handle, and when it was the last one closes
// the file and wipes its content key and cached plaintext.
func (fl *File) Close() error {
	fl.mu.Lock()
	if fl.closed {
		fl.mu.Unlock()
		return nil
	}
	fl.closed = true
	fl.mu.Unlock()

	of := fl.of
	fs := of.fs
	var err error
	if fs.enter() == nil { // after a lock, FS.Close already flushed
		of.mu.Lock()
		err = of.flush()
		of.mu.Unlock()
		fs.leave()
	}
	fs.mu.Lock()
	of.refs--
	last := of.refs == 0
	if last && fs.openFiles[of.path] == of {
		delete(fs.openFiles, of.path)
	}
	fs.mu.Unlock()
	if last {
		if cerr := of.close(); err == nil {
			err = cerr
		}
	}
	return err
}

// close releases the descriptor and wipes secrets. Lock order: FS.closeMu,
// then openFile.mu, then FS.mu.
func (of *openFile) close() error {
	of.mu.Lock()
	defer of.mu.Unlock()
	if of.closed {
		return nil
	}
	of.closed = true
	err := of.f.Close()
	of.header.Destroy()
	for _, b := range of.dirty {
		clear(b)
	}
	of.dirty = nil
	of.invalidateCache()
	return err
}

func (of *openFile) invalidateCache() {
	clear(of.cache)
	of.cache, of.cacheIdx = nil, -1
}

// chunk returns the current plaintext of chunk idx (do not modify it).
func (of *openFile) chunk(idx int64) ([]byte, error) {
	if b, ok := of.dirty[idx]; ok {
		return b, nil
	}
	if idx == of.cacheIdx {
		return of.cache, nil
	}
	if idx*vault.CleartextChunkSize >= of.diskSize {
		return nil, nil // not on disk yet
	}
	c := of.fs.v.Content
	pos := int64(c.HeaderSize()) + idx*int64(len(of.chunkBuf))
	n, err := readFullAt(of.f, of.chunkBuf, pos)
	if err != nil {
		return nil, fmt.Errorf("%s: read chunk %d: %w", of.name, idx, err)
	}
	pt, err := c.DecryptChunk(of.header, uint64(idx), of.chunkBuf[:n])
	if err != nil {
		return nil, fmt.Errorf("%s: chunk %d: %w", of.name, idx, err)
	}
	of.invalidateCache()
	of.cache, of.cacheIdx = pt, idx
	return pt, nil
}

// chunkForWrite returns a private, full-capacity copy of chunk idx to modify.
func (of *openFile) chunkForWrite(idx int64) ([]byte, error) {
	if b, ok := of.dirty[idx]; ok {
		return b, nil
	}
	cur, err := of.chunk(idx)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, len(cur), vault.CleartextChunkSize)
	copy(buf, cur)
	if idx == of.cacheIdx {
		of.invalidateCache() // the dirty copy supersedes it
	}
	return buf, nil
}

// fill writes p (or zeros if p is nil) over [from, to), chunk by chunk.
// from must not be past the current size.
func (of *openFile) fill(from, to int64, p []byte) error {
	for off := from; off < to; {
		idx := off / vault.CleartextChunkSize
		in := int(off % vault.CleartextChunkSize)
		n := int(min(to-off, int64(vault.CleartextChunkSize-in)))
		buf, err := of.chunkForWrite(idx)
		if err != nil {
			return err
		}
		if need := in + n; len(buf) < need {
			buf = buf[:need] // capacity is a full chunk; new bytes are zero
		}
		if p != nil {
			copy(buf[in:in+n], p[off-from:])
		} else {
			clear(buf[in : in+n])
		}
		of.dirty[idx] = buf
		off += int64(n)
		if off > of.size {
			of.size = off
		}
		if len(of.dirty) >= maxDirtyChunks {
			if err := of.flush(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (of *openFile) cipherSize(size int64) int64 {
	c := of.fs.v.Content
	full := size / vault.CleartextChunkSize
	n := int64(c.HeaderSize()) + full*int64(vault.CiphertextChunkSize(c))
	if rem := size % vault.CleartextChunkSize; rem > 0 {
		n += rem + int64(c.ChunkOverhead())
	}
	return n
}

// flush encrypts the dirty chunks with fresh nonces, writes them in place
// and trims the file if it shrank.
func (of *openFile) flush() error {
	if len(of.dirty) == 0 && of.size == of.diskSize {
		return nil
	}
	if !of.writable {
		return ErrReadOnly
	}
	c := of.fs.v.Content
	idxs := make([]int64, 0, len(of.dirty))
	for idx := range of.dirty {
		idxs = append(idxs, idx)
	}
	slices.Sort(idxs)
	for _, idx := range idxs {
		ct, err := c.EncryptChunk(of.header, uint64(idx), of.dirty[idx])
		if err != nil {
			return err
		}
		pos := int64(c.HeaderSize()) + idx*int64(vault.CiphertextChunkSize(c))
		if _, err := of.f.WriteAt(ct, pos); err != nil {
			return fmt.Errorf("%s: write chunk %d: %w", of.name, idx, err)
		}
	}
	if of.size < of.diskSize {
		if err := of.f.Truncate(of.cipherSize(of.size)); err != nil {
			return fmt.Errorf("%s: truncate: %w", of.name, err)
		}
	}
	for _, idx := range idxs {
		clear(of.dirty[idx])
		delete(of.dirty, idx)
	}
	of.diskSize = of.size
	return nil
}

// readFullAt reads until buf is full or EOF; a short final chunk is normal.
func readFullAt(r io.ReaderAt, buf []byte, off int64) (int, error) {
	n, err := r.ReadAt(buf, off)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

func readFull(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		err = nil
	}
	return n, err
}
