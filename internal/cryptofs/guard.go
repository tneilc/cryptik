package cryptofs

import (
	"errors"
	"time"
)

// ErrLocked is returned by every operation after the FS has been closed.
var ErrLocked = errors.New("vault is locked")

// enter starts an operation: it blocks Close until leave and records the
// access time. Exported methods must not call each other (RWMutex read locks
// are not reentrant once a writer waits); they call the unexported versions.
func (f *FS) enter() error {
	f.closeMu.RLock()
	if f.closed {
		f.closeMu.RUnlock()
		return ErrLocked
	}
	f.lastAccess.Store(time.Now().UnixNano())
	return nil
}

func (f *FS) leave() { f.closeMu.RUnlock() }

// LastAccess is when the vault was last used, for idle auto-lock.
func (f *FS) LastAccess() time.Time { return time.Unix(0, f.lastAccess.Load()) }

// Close locks the FS: it waits for running operations, closes open files
// (wiping their content keys) and wipes the vault keys. Later operations,
// including reads on files that were open, fail with ErrLocked.
func (f *FS) Close() {
	f.closeMu.Lock()
	defer f.closeMu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	f.mu.Lock()
	files := make([]*File, 0, len(f.files))
	for fl := range f.files {
		files = append(files, fl)
	}
	clear(f.dirIDs)
	f.mu.Unlock()
	for _, fl := range files {
		fl.close()
	}
	f.v.Close()
}

// ReadDir lists the cleartext entries of the directory with dirID.
// Entries that fail to decrypt (sync conflict copies, foreign files) are
// skipped.
func (f *FS) ReadDir(dirID string) ([]Entry, error) {
	if err := f.enter(); err != nil {
		return nil, err
	}
	defer f.leave()
	return f.readDir(dirID)
}

// Lookup finds name in the directory with dirID without listing it.
func (f *FS) Lookup(dirID, name string) (Entry, error) {
	if err := f.enter(); err != nil {
		return Entry{}, err
	}
	defer f.leave()
	return f.lookup(dirID, name)
}

// Resolve walks a slash-separated cleartext path from the root. It returns
// the entry and, for directories, its directory ID. The root itself is
// returned as an Entry with Kind KindDir and empty Name.
func (f *FS) Resolve(p string) (Entry, string, error) {
	if err := f.enter(); err != nil {
		return Entry{}, "", err
	}
	defer f.leave()
	return f.resolve(p)
}

// DirID returns the directory ID of a directory entry (cached).
func (f *FS) DirID(e Entry) (string, error) {
	if err := f.enter(); err != nil {
		return "", err
	}
	defer f.leave()
	return f.getDirID(e)
}

// Stat returns cleartext metadata. It resolves the entry's kind if ReadDir
// left it unchecked, so the returned Kind is authoritative.
func (f *FS) Stat(e Entry) (Info, error) {
	if err := f.enter(); err != nil {
		return Info{}, err
	}
	defer f.leave()
	return f.stat(e)
}

// Readlink returns a symlink's cleartext target.
func (f *FS) Readlink(e Entry) (string, error) {
	if err := f.enter(); err != nil {
		return "", err
	}
	defer f.leave()
	return f.readlink(e)
}

// Open opens a file entry for reading. Close the File when done; closing
// the FS closes it too.
func (f *FS) Open(e Entry) (*File, error) {
	if err := f.enter(); err != nil {
		return nil, err
	}
	defer f.leave()
	fl, err := f.open(e)
	if err != nil {
		return nil, err
	}
	fl.fs = f
	f.mu.Lock()
	f.files[fl] = struct{}{}
	f.mu.Unlock()
	return fl, nil
}
