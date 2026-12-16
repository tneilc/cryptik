package cryptofs

import (
	"errors"
	"log"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

var (
	// ErrLocked is returned by every operation after the FS has been closed.
	ErrLocked = errors.New("vault is locked")
	// ErrReadOnly is returned for changes to a read-only FS.
	ErrReadOnly = errors.New("vault is unlocked read-only")
)

func lockLog(op, name string, err error) { log.Printf("cryptofs: %s %s: %v", op, name, err) }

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
	files := make([]*openFile, 0, len(f.openFiles))
	for _, of := range f.openFiles {
		files = append(files, of)
	}
	clear(f.openFiles)
	clear(f.dirIDs)
	f.mu.Unlock()
	for _, of := range files {
		// Save buffered writes before the keys go (force-lock with files
		// open); then wipe the file's secrets.
		of.mu.Lock()
		if err := of.flush(); err != nil && !errors.Is(err, ErrReadOnly) {
			lockLog("flush on lock", of.name, err)
		}
		of.mu.Unlock()
		of.close()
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
	ents, conflicts, err := f.listDir(dirID)
	if err != nil || len(conflicts) == 0 || f.readOnly {
		return ents, err
	}
	f.nsMu.Lock()
	defer f.nsMu.Unlock()
	return append(ents, f.resolveConflicts(dirID, conflicts)...), nil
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

// Open opens a file entry for reading, and also for writing if writable.
// Close the File when done; closing the FS closes it too.
func (f *FS) Open(e Entry, writable bool) (*File, error) {
	if err := f.enter(); err != nil {
		return nil, err
	}
	defer f.leave()
	return f.open(e, writable)
}

// RootEntry is the entry of the vault's root directory.
func (f *FS) RootEntry() Entry {
	return Entry{Kind: KindDir, Node: f.v.DataPath(vault.RootDirID), resolved: true}
}
