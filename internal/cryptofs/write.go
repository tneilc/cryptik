package cryptofs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

// Changes follow cryptofs (the library in the Cryptomator apps) step by step,
// so vaults written here stay readable everywhere:
//
//	file      d/XX/YYY/<enc>.c9r                       (encrypted content)
//	dir       d/XX/YYY/<enc>.c9r/dir.c9r               (new dir ID, plain)
//	          d/<hash of dir ID>/dirid.c9r             (dir ID backup, encrypted)
//	symlink   d/XX/YYY/<enc>.c9r/symlink.c9r           (encrypted target)
//	long name d/XX/YYY/<sha1>.c9s/name.c9s             (the <enc>.c9r name)
//	                             + contents.c9r | dir.c9r | symlink.c9r

const maxNameBytes = 255 // NAME_MAX, what Linux programs expect

func errIsDir(k Kind) error {
	if k == KindDir {
		return syscall.EISDIR
	}
	return syscall.EINVAL
}

func validName(name string) error {
	switch {
	case name == "" || name == "." || name == "..":
		return syscall.EINVAL
	case len(name) > maxNameBytes:
		return syscall.ENAMETOOLONG
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' || name[i] == 0 {
			return syscall.EINVAL
		}
	}
	return nil
}

// target is where a cleartext name lives in a directory.
type target struct {
	node      string // .c9r file/folder or .c9s folder
	encName   string // <enc>.c9r, the content of name.c9s when shortened
	shortened bool
}

func (f *FS) targetFor(dirID, name string) target {
	enc := f.v.Names.EncryptName(name, dirID) + vault.EncryptedExt
	data := f.v.DataPath(dirID)
	if len(enc) > f.v.Config.ShorteningThreshold {
		return target{node: filepath.Join(data, vault.ShortenName(enc)), encName: enc, shortened: true}
	}
	return target{node: filepath.Join(data, enc), encName: enc}
}

func (t target) entry(name string, k Kind) Entry {
	return Entry{Name: name, Kind: k, Node: t.node, resolved: true, shortened: t.shortened}
}

// beginChange enters a write operation: not locked, not read-only, and with
// namespace changes serialized. Call the returned func when done.
func (f *FS) beginChange() (func(), error) {
	if err := f.enter(); err != nil {
		return nil, err
	}
	if f.readOnly {
		f.leave()
		return nil, ErrReadOnly
	}
	f.nsMu.Lock()
	return func() { f.nsMu.Unlock(); f.leave() }, nil
}

// mustNotExist fails with fs.ErrExist if name is taken in dirID.
func (f *FS) mustNotExist(dirID, name string) error {
	_, err := f.lookup(dirID, name)
	switch {
	case err == nil:
		return fs.ErrExist
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return err
}

func writeNew(path string, data []byte) error {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = fh.Write(data)
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// makeNodeDir creates a folder node (and name.c9s if shortened).
func makeNodeDir(t target) error {
	if err := os.Mkdir(t.node, 0o700); err != nil {
		return err
	}
	if t.shortened {
		if err := writeNew(filepath.Join(t.node, vault.LongNameFile), []byte(t.encName)); err != nil {
			os.Remove(t.node)
			return err
		}
	}
	return nil
}

// Create makes a new empty file and opens it for writing.
func (f *FS) Create(dirID, name string) (Entry, *File, error) {
	if err := validName(name); err != nil {
		return Entry{}, nil, err
	}
	done, err := f.beginChange()
	if err != nil {
		return Entry{}, nil, err
	}
	defer done()
	if err := f.mustNotExist(dirID, name); err != nil {
		return Entry{}, nil, err
	}
	t := f.targetFor(dirID, name)
	content := t.node
	if t.shortened {
		if err := makeNodeDir(t); err != nil {
			return Entry{}, nil, err
		}
		content = filepath.Join(t.node, vault.ContentsFile)
	}
	fl, err := f.createFile(content, name)
	if err != nil {
		if t.shortened {
			os.RemoveAll(t.node)
		}
		return Entry{}, nil, err
	}
	return t.entry(name, KindFile), fl, nil
}

// Mkdir creates a directory and returns its entry and new directory ID.
func (f *FS) Mkdir(dirID, name string) (Entry, string, error) {
	if err := validName(name); err != nil {
		return Entry{}, "", err
	}
	done, err := f.beginChange()
	if err != nil {
		return Entry{}, "", err
	}
	defer done()
	if err := f.mustNotExist(dirID, name); err != nil {
		return Entry{}, "", err
	}
	t := f.targetFor(dirID, name)
	id := vault.NewDirID()
	backup, err := f.v.EncryptContent([]byte(id))
	if err != nil {
		return Entry{}, "", err
	}
	data := f.v.DataPath(id)
	fail := func(err error) (Entry, string, error) {
		os.RemoveAll(t.node)
		os.RemoveAll(data)
		return Entry{}, "", err
	}
	if err := makeNodeDir(t); err != nil {
		return Entry{}, "", err
	}
	if err := writeNew(filepath.Join(t.node, vault.DirFile), []byte(id)); err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(data, 0o700); err != nil {
		return fail(err)
	}
	if err := writeNew(filepath.Join(data, vault.DirIDBackup), backup); err != nil {
		return fail(err)
	}
	f.mu.Lock()
	f.dirIDs[t.node] = id
	f.mu.Unlock()
	return t.entry(name, KindDir), id, nil
}

// Symlink creates a symbolic link to linkTarget.
func (f *FS) Symlink(dirID, name, linkTarget string) (Entry, error) {
	if err := validName(name); err != nil {
		return Entry{}, err
	}
	done, err := f.beginChange()
	if err != nil {
		return Entry{}, err
	}
	defer done()
	if err := f.mustNotExist(dirID, name); err != nil {
		return Entry{}, err
	}
	ct, err := f.v.EncryptContent([]byte(linkTarget))
	if err != nil {
		return Entry{}, err
	}
	t := f.targetFor(dirID, name)
	if err := makeNodeDir(t); err != nil {
		return Entry{}, err
	}
	if err := writeNew(filepath.Join(t.node, vault.SymlinkFile), ct); err != nil {
		os.RemoveAll(t.node)
		return Entry{}, err
	}
	return t.entry(name, KindSymlink), nil
}

// Remove deletes a file or symlink. Handles that have the file open keep
// working until closed, like on a normal filesystem.
func (f *FS) Remove(dirID, name string) error {
	done, err := f.beginChange()
	if err != nil {
		return err
	}
	defer done()
	e, err := f.lookup(dirID, name)
	if err != nil {
		return err
	}
	if e.Kind == KindDir {
		return syscall.EISDIR
	}
	return f.removeEntry(e)
}

func (f *FS) removeEntry(e Entry) error {
	cp := e.contentPath()
	var err error
	if e.Kind == KindFile && !e.shortened {
		err = os.Remove(e.Node)
	} else {
		err = os.RemoveAll(e.Node)
	}
	if err != nil {
		return err
	}
	f.mu.Lock()
	delete(f.openFiles, cp) // a new file at this path must not share state
	f.mu.Unlock()
	return nil
}

// Rmdir deletes an empty directory.
func (f *FS) Rmdir(dirID, name string) error {
	done, err := f.beginChange()
	if err != nil {
		return err
	}
	defer done()
	e, err := f.lookup(dirID, name)
	if err != nil {
		return err
	}
	if e.Kind != KindDir {
		return syscall.ENOTDIR
	}
	return f.rmdirEntry(e)
}

func (f *FS) rmdirEntry(e Entry) error {
	id, err := f.getDirID(e)
	if err != nil {
		return err
	}
	ents, err := f.readDir(id)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(ents) > 0 {
		return syscall.ENOTEMPTY
	}
	data := f.v.DataPath(id)
	backup := filepath.Join(data, vault.DirIDBackup)
	if err := os.Remove(backup); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Remove(data); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// Something we can't read is still in there (e.g. a sync conflict
		// copy). Never delete what might be user data: restore and refuse.
		if ct, eerr := f.v.EncryptContent([]byte(id)); eerr == nil {
			writeNew(backup, ct)
		}
		return fmt.Errorf("%s: %w (contains files cryptik can't read; check it in Cryptomator)", e.Name, syscall.ENOTEMPTY)
	}
	if err := os.RemoveAll(e.Node); err != nil {
		return err
	}
	f.mu.Lock()
	delete(f.dirIDs, e.Node)
	f.mu.Unlock()
	return nil
}

// Rename moves oldName in oldDirID to newName in newDirID, replacing an
// existing file (or empty directory) there unless noReplace is set. It
// returns the moved entry. Directories keep their ID, so their contents do
// not move on disk.
func (f *FS) Rename(oldDirID, oldName, newDirID, newName string, noReplace bool) (Entry, error) {
	if err := validName(newName); err != nil {
		return Entry{}, err
	}
	done, err := f.beginChange()
	if err != nil {
		return Entry{}, err
	}
	defer done()

	src, err := f.lookup(oldDirID, oldName)
	if err != nil {
		return Entry{}, err
	}
	dst := f.targetFor(newDirID, newName)
	moved := dst.entry(newName, src.Kind)
	if src.Node == dst.node {
		return moved, nil
	}
	if src.Kind == KindDir {
		if err := f.mustNotBeAncestor(src, newDirID); err != nil {
			return Entry{}, err
		}
	}

	existing, err := f.lookup(newDirID, newName)
	switch {
	case err == nil:
		if noReplace {
			return Entry{}, fs.ErrExist
		}
		switch {
		case src.Kind == KindDir && existing.Kind != KindDir:
			return Entry{}, syscall.ENOTDIR
		case src.Kind != KindDir && existing.Kind == KindDir:
			return Entry{}, syscall.EISDIR
		case existing.Kind == KindDir:
			err = f.rmdirEntry(existing)
		default:
			err = f.removeEntry(existing)
		}
		if err != nil {
			return Entry{}, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return Entry{}, err
	}

	if err := f.move(src, dst); err != nil {
		return Entry{}, err
	}

	f.mu.Lock()
	if src.Kind == KindDir {
		if id, ok := f.dirIDs[src.Node]; ok {
			delete(f.dirIDs, src.Node)
			f.dirIDs[dst.node] = id
		}
	} else if of, ok := f.openFiles[src.contentPath()]; ok {
		delete(f.openFiles, src.contentPath())
		of.path = moved.contentPath()
		f.openFiles[of.path] = of
	}
	f.mu.Unlock()
	return moved, nil
}

// move relocates the ciphertext node, converting between plain (.c9r) and
// shortened (.c9s) form as the new name requires.
func (f *FS) move(src Entry, dst target) error {
	nameFile := filepath.Join(dst.node, vault.LongNameFile)
	if src.Kind == KindFile {
		switch {
		case !src.shortened && !dst.shortened:
			return os.Rename(src.Node, dst.node)
		case src.shortened && dst.shortened:
			if err := os.Rename(src.Node, dst.node); err != nil {
				return err
			}
			return os.WriteFile(nameFile, []byte(dst.encName), 0o600)
		case !src.shortened && dst.shortened:
			if err := makeNodeDir(dst); err != nil {
				return err
			}
			if err := os.Rename(src.Node, filepath.Join(dst.node, vault.ContentsFile)); err != nil {
				os.RemoveAll(dst.node)
				return err
			}
			return nil
		default: // shortened -> plain
			if err := os.Rename(filepath.Join(src.Node, vault.ContentsFile), dst.node); err != nil {
				return err
			}
			return os.RemoveAll(src.Node)
		}
	}
	// Directories and symlinks are folders in both forms.
	if err := os.Rename(src.Node, dst.node); err != nil {
		return err
	}
	if dst.shortened {
		return os.WriteFile(nameFile, []byte(dst.encName), 0o600)
	}
	if src.shortened {
		return os.Remove(nameFile)
	}
	return nil
}

// mustNotBeAncestor refuses to move a directory into itself or below it.
// Directory IDs don't record parents, so this walks every directory below
// src (only for directory moves; usually small).
func (f *FS) mustNotBeAncestor(src Entry, newDirID string) error {
	srcID, err := f.getDirID(src)
	if err != nil {
		return err
	}
	// The vault has no parent links, so search down from src. A damaged
	// vault can contain loops (a folder whose dir.c9r names an ancestor):
	// visit each ID once. Under FUSE the kernel already refuses moving a
	// folder into itself, so stopping early on huge trees is harmless.
	const maxVisit = 100_000
	seen := map[string]bool{}
	stack := []string{srcID}
	for len(stack) > 0 && len(seen) < maxVisit {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if id == newDirID {
			return syscall.EINVAL
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		ents, err := f.readDir(id)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if e.Kind != KindDir {
				continue
			}
			if err := f.resolveKind(&e); err != nil || e.Kind != KindDir {
				continue
			}
			child, err := f.getDirID(e)
			if err != nil {
				return err
			}
			stack = append(stack, child)
		}
	}
	return nil
}

// SetModTime sets the modification time of an entry.
func (f *FS) SetModTime(e Entry, t time.Time) error {
	done, err := f.beginChange()
	if err != nil {
		return err
	}
	defer done()
	if err := f.resolveKind(&e); err != nil {
		return err
	}
	p := e.Node
	if e.Kind != KindDir {
		p = e.contentPath()
	}
	return os.Chtimes(p, t, t)
}

// Truncate sets a file's size without an open handle.
func (f *FS) Truncate(e Entry, size int64) error {
	if err := f.enter(); err != nil {
		return err
	}
	fl, err := f.open(e, true)
	f.leave()
	if err != nil {
		return err
	}
	err = fl.Truncate(size)
	if cerr := fl.Close(); err == nil {
		err = cerr
	}
	return err
}
