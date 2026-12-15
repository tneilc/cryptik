package cryptofs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/tneilc/cryptik/internal/vault"
)

// File is an open cleartext file. It implements io.ReaderAt and is safe for
// concurrent use.
type File struct {
	fs     *FS // set by FS.Open
	name   string
	f      *os.File
	c      vault.ContentCryptor
	header *vault.FileHeader
	size   int64

	mu       sync.Mutex
	cacheIdx int64 // chunk number held in cache, -1 if none
	cache    []byte
	chunkBuf []byte
}

// Open opens a file entry for reading.
func (f *FS) open(e Entry) (*File, error) {
	if err := f.resolveKind(&e); err != nil {
		return nil, err
	}
	if e.Kind != KindFile {
		return nil, fmt.Errorf("%s: not a regular file", e.Name)
	}
	fh, err := os.Open(e.contentPath())
	if err != nil {
		return nil, err
	}
	file, err := newFile(e.Name, fh, f.v.Content)
	if err != nil {
		fh.Close()
		return nil, err
	}
	return file, nil
}

func newFile(name string, fh *os.File, c vault.ContentCryptor) (*File, error) {
	st, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	size, err := vault.CleartextSize(c, st.Size())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	hdr := make([]byte, c.HeaderSize())
	if _, err := fh.ReadAt(hdr, 0); err != nil {
		return nil, fmt.Errorf("%s: read header: %w", name, err)
	}
	h, err := c.DecryptHeader(hdr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &File{
		name: name, f: fh, c: c, header: h, size: size,
		cacheIdx: -1,
		chunkBuf: make([]byte, vault.CiphertextChunkSize(c)),
	}, nil
}

// Size is the cleartext size at the time the file was opened.
func (f *File) Size() int64 { return f.size }

// ReadAt reads cleartext bytes, decrypting only the chunks it needs.
func (f *File) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if err := f.fs.enter(); err != nil {
		return 0, err
	}
	defer f.fs.leave()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.f == nil {
		return 0, os.ErrClosed
	}
	n := 0
	for n < len(p) && off < f.size {
		idx := off / vault.CleartextChunkSize
		chunk, err := f.chunk(idx)
		if err != nil {
			return n, err
		}
		inChunk := int(off - idx*vault.CleartextChunkSize)
		if inChunk >= len(chunk) {
			break
		}
		c := copy(p[n:], chunk[inChunk:])
		n += c
		off += int64(c)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// chunk returns the decrypted chunk idx; f.mu must be held. The one-chunk
// cache makes small sequential reads cheap.
func (f *File) chunk(idx int64) ([]byte, error) {
	if idx == f.cacheIdx {
		return f.cache, nil
	}
	pos := int64(f.c.HeaderSize()) + idx*int64(len(f.chunkBuf))
	n, err := readFullAt(f.f, f.chunkBuf, pos)
	if err != nil {
		return nil, fmt.Errorf("%s: read chunk %d: %w", f.name, idx, err)
	}
	pt, err := f.c.DecryptChunk(f.header, uint64(idx), f.chunkBuf[:n])
	if err != nil {
		f.cacheIdx = -1
		return nil, fmt.Errorf("%s: chunk %d: %w", f.name, idx, err)
	}
	clear(f.cache)
	f.cache, f.cacheIdx = pt, idx
	return pt, nil
}

// Close releases the file and wipes its content key and cached plaintext.
func (f *File) Close() error {
	f.fs.mu.Lock()
	delete(f.fs.files, f)
	f.fs.mu.Unlock()
	return f.close()
}

// close does the work of Close without touching the FS's file set. Lock
// order is FS.closeMu, then File.mu, then FS.mu.
func (f *File) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.f == nil {
		return nil
	}
	err := f.f.Close()
	f.f = nil
	f.header.Destroy()
	clear(f.cache)
	f.cache, f.cacheIdx = nil, -1
	return err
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
