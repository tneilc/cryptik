// Package cryptofs gives a cleartext view of an unlocked vault: listing,
// reading, and (unless read-only) creating, writing, renaming and deleting,
// all in Cryptomator's vault format 8. It works on any path (local disk,
// rclone mount, USB) and knows nothing about FUSE.
package cryptofs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

// Kind is the type of a cleartext node.
type Kind int

const (
	KindFile Kind = iota
	KindDir
	KindSymlink
)

func (k Kind) String() string {
	switch k {
	case KindDir:
		return "dir"
	case KindSymlink:
		return "symlink"
	}
	return "file"
}

// maxSmallFile bounds files we read whole into memory (dir.c9r, name.c9s,
// symlink.c9r) so a corrupt or hostile vault cannot exhaust memory.
const maxSmallFile = 64 * 1024

// Entry is one cleartext directory entry.
type Entry struct {
	Name string
	Kind Kind
	// Node is the ciphertext path that represents the entry: the .c9r file
	// for a plain file, or the .c9r/.c9s folder for anything else.
	Node string
	// resolved is false for .c9r folders whose dir/symlink kind ReadDir did
	// not check (to save a round trip per subfolder); Lookup always resolves.
	resolved  bool
	shortened bool
}

// contentPath is the ciphertext file holding a file's or symlink's bytes.
func (e Entry) contentPath() string {
	switch {
	case e.Kind == KindSymlink:
		return filepath.Join(e.Node, vault.SymlinkFile)
	case e.shortened:
		return filepath.Join(e.Node, vault.ContentsFile)
	}
	return e.Node
}

// Info is the cleartext metadata of an entry.
type Info struct {
	Kind    Kind
	Size    int64
	ModTime time.Time
}

// FS is a view of an unlocked vault. All methods are safe for concurrent
// use. After Close every method fails with ErrLocked.
type FS struct {
	v        *vault.Vault
	readOnly bool

	// nsMu serializes namespace changes (create, mkdir, rename, delete).
	nsMu sync.Mutex

	// closeMu is held for reading by every operation and for writing by
	// Close, so keys are never wiped while an operation is using them.
	closeMu sync.RWMutex
	closed  bool

	lastAccess atomic.Int64 // unix nanoseconds, for idle auto-lock

	mu        sync.Mutex
	dirIDs    map[string]string    // Node path -> directory ID
	openFiles map[string]*openFile // content path -> shared open state
}

// New wraps an unlocked vault. The FS takes ownership of v: Close wipes it.
// A read-only FS refuses every change with ErrReadOnly.
func New(v *vault.Vault, readOnly bool) *FS {
	f := &FS{v: v, readOnly: readOnly, dirIDs: map[string]string{}, openFiles: map[string]*openFile{}}
	f.lastAccess.Store(time.Now().UnixNano())
	return f
}

// Vault returns the underlying vault.
func (f *FS) Vault() *vault.Vault { return f.v }

// ReadOnly reports whether the FS refuses changes.
func (f *FS) ReadOnly() bool { return f.readOnly }

// readDir lists the cleartext entries of the directory with dirID. Entries
// that fail to decrypt (foreign files, unresolved sync conflicts) are
// skipped.
func (f *FS) readDir(dirID string) ([]Entry, error) {
	ents, _, err := f.listDir(dirID)
	return ents, err
}

// listDir is readDir that also returns the sync-conflict copies it found
// (see conflict.go).
func (f *FS) listDir(dirID string) ([]Entry, []conflict, error) {
	dataPath := f.v.DataPath(dirID)
	ents, err := os.ReadDir(dataPath)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Entry, 0, len(ents))
	var conflicts []conflict
	for _, de := range ents {
		e, c, kind := f.entryFromListing(dataPath, dirID, de)
		switch kind {
		case listedEntry:
			out = append(out, e)
		case listedConflict:
			conflicts = append(conflicts, c)
		}
	}
	return out, conflicts, nil
}

const (
	listedNothing = iota
	listedEntry
	listedConflict
)

func (f *FS) entryFromListing(dataPath, dirID string, de fs.DirEntry) (Entry, conflict, int) {
	name := de.Name()
	node := filepath.Join(dataPath, name)
	switch {
	case strings.HasSuffix(name, vault.EncryptedExt) && name != vault.DirIDBackup:
		plain, err := f.v.Names.DecryptName(strings.TrimSuffix(name, vault.EncryptedExt), dirID)
		if err != nil {
			if c, ok := f.findConflict(dataPath, dirID, de); ok {
				return Entry{}, c, listedConflict
			}
			return Entry{}, conflict{}, listedNothing
		}
		if !de.IsDir() {
			return Entry{Name: plain, Kind: KindFile, Node: node, resolved: true}, conflict{}, listedEntry
		}
		// Folder: a directory (dir.c9r) or a symlink (symlink.c9r). Directories
		// are far more common, so assume one until Lookup checks.
		return Entry{Name: plain, Kind: KindDir, Node: node}, conflict{}, listedEntry

	case strings.HasSuffix(name, vault.ShortenedExt) && de.IsDir():
		long, plain, err := f.readLongName(node, dirID)
		if err != nil {
			return Entry{}, conflict{}, listedNothing
		}
		if c, ok := shortenedConflict(dataPath, name, long, plain); ok {
			return Entry{}, c, listedConflict
		}
		e := Entry{Name: plain, Node: node, shortened: true}
		if f.resolveKind(&e) != nil {
			return Entry{}, conflict{}, listedNothing
		}
		return e, conflict{}, listedEntry
	}
	return Entry{}, conflict{}, listedNothing
}

// readLongName reads a .c9s folder's name.c9s and decrypts it. It returns
// the long ciphertext name (with .c9r) and the cleartext name.
func (f *FS) readLongName(node, dirID string) (string, string, error) {
	raw, err := readSmall(filepath.Join(node, vault.LongNameFile))
	if err != nil {
		return "", "", err
	}
	long := strings.TrimSpace(string(raw))
	plain, err := f.v.Names.DecryptName(strings.TrimSuffix(long, vault.EncryptedExt), dirID)
	return long, plain, err
}

func (f *FS) resolveShortened(node, dirID string) (Entry, error) {
	_, plain, err := f.readLongName(node, dirID)
	if err != nil {
		return Entry{}, err
	}
	e := Entry{Name: plain, Node: node, shortened: true}
	return e, f.resolveKind(&e)
}

// resolveKind determines what a ciphertext folder represents.
func (f *FS) resolveKind(e *Entry) error {
	if e.resolved {
		return nil
	}
	candidates := []struct {
		file string
		kind Kind
	}{{vault.DirFile, KindDir}, {vault.SymlinkFile, KindSymlink}}
	if e.shortened {
		candidates = append(candidates, struct {
			file string
			kind Kind
		}{vault.ContentsFile, KindFile})
	}
	for _, c := range candidates {
		if _, err := os.Stat(filepath.Join(e.Node, c.file)); err == nil {
			e.Kind, e.resolved = c.kind, true
			return nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return fmt.Errorf("%s: %w (unknown node type)", e.Node, fs.ErrNotExist)
}

// Lookup finds name in the directory with dirID without listing it.
func (f *FS) lookup(dirID, name string) (Entry, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return Entry{}, fs.ErrNotExist
	}
	dataPath := f.v.DataPath(dirID)
	encName := f.v.Names.EncryptName(name, dirID) + vault.EncryptedExt

	if len(encName) > f.v.Config.ShorteningThreshold {
		node := filepath.Join(dataPath, vault.ShortenName(encName))
		if _, err := os.Stat(node); err != nil {
			return Entry{}, err
		}
		e, err := f.resolveShortened(node, dirID)
		if err != nil {
			return Entry{}, err
		}
		e.Name = name
		return e, nil
	}

	node := filepath.Join(dataPath, encName)
	st, err := os.Stat(node)
	if err != nil {
		return Entry{}, err
	}
	if !st.IsDir() {
		return Entry{Name: name, Kind: KindFile, Node: node, resolved: true}, nil
	}
	e := Entry{Name: name, Node: node}
	return e, f.resolveKind(&e)
}

// Resolve walks a slash-separated cleartext path from the root. It returns
// the entry and, for directories, its directory ID. The root itself is
// returned as an Entry with Kind KindDir and empty Name.
func (f *FS) resolve(p string) (Entry, string, error) {
	dirID := vault.RootDirID
	e := Entry{Kind: KindDir, Node: f.v.DataPath(dirID), resolved: true}
	for _, part := range strings.Split(path.Clean("/"+p), "/") {
		if part == "" {
			continue
		}
		if e.Kind != KindDir {
			return Entry{}, "", fmt.Errorf("%s: not a directory", e.Name)
		}
		var err error
		if e, err = f.lookup(dirID, part); err != nil {
			return Entry{}, "", fmt.Errorf("%s: %w", part, err)
		}
		if e.Kind == KindDir {
			if dirID, err = f.getDirID(e); err != nil {
				return Entry{}, "", err
			}
		}
	}
	return e, dirID, nil
}

// DirID returns the directory ID of a directory entry (cached).
func (f *FS) getDirID(e Entry) (string, error) {
	if e.Kind != KindDir {
		return "", fmt.Errorf("%s: not a directory", e.Name)
	}
	f.mu.Lock()
	id, ok := f.dirIDs[e.Node]
	f.mu.Unlock()
	if ok {
		return id, nil
	}
	b, err := readSmall(filepath.Join(e.Node, vault.DirFile))
	if err != nil {
		return "", err
	}
	id = strings.TrimSpace(string(b))
	if id == "" || len(id) > 64 {
		return "", fmt.Errorf("%s: invalid directory ID", e.Node)
	}
	f.mu.Lock()
	f.dirIDs[e.Node] = id
	f.mu.Unlock()
	return id, nil
}

// Stat returns cleartext metadata. It resolves the entry's kind if ReadDir
// left it unchecked, so the returned Kind is authoritative.
func (f *FS) stat(e Entry) (Info, error) {
	if err := f.resolveKind(&e); err != nil {
		return Info{}, err
	}
	if e.Kind == KindDir {
		st, err := os.Stat(e.Node)
		if err != nil {
			return Info{}, err
		}
		return Info{Kind: KindDir, ModTime: st.ModTime()}, nil
	}
	cp := e.contentPath()
	st, err := os.Stat(cp)
	if err != nil {
		return Info{}, err
	}
	// An open file's size includes writes not yet flushed to disk.
	f.mu.Lock()
	of := f.openFiles[cp]
	f.mu.Unlock()
	if of != nil {
		of.mu.Lock()
		size := of.size
		of.mu.Unlock()
		return Info{Kind: e.Kind, Size: size, ModTime: st.ModTime()}, nil
	}
	size, err := vault.CleartextSize(f.v.Content, st.Size())
	if err != nil {
		return Info{}, fmt.Errorf("%s: %w", e.Name, err)
	}
	return Info{Kind: e.Kind, Size: size, ModTime: st.ModTime()}, nil
}

// Readlink returns a symlink's cleartext target.
func (f *FS) readlink(e Entry) (string, error) {
	if err := f.resolveKind(&e); err != nil {
		return "", err
	}
	if e.Kind != KindSymlink {
		return "", fmt.Errorf("%s: not a symlink", e.Name)
	}
	ct, err := readSmall(e.contentPath())
	if err != nil {
		return "", err
	}
	pt, err := f.v.DecryptContent(ct)
	if err != nil {
		return "", fmt.Errorf("%s: %w", e.Name, err)
	}
	return string(pt), nil
}

func readSmall(p string) ([]byte, error) {
	fh, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	buf := make([]byte, maxSmallFile+1)
	n, err := readFull(fh, buf)
	if err != nil {
		return nil, err
	}
	if n > maxSmallFile {
		return nil, fmt.Errorf("%s: unexpectedly large", p)
	}
	return buf[:n], nil
}
