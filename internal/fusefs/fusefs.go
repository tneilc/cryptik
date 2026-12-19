// Package fusefs exposes a cryptofs.FS as a FUSE filesystem, read-write or
// read-only depending on the FS.
package fusefs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	gofs "github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/tneilc/cryptik/internal/cryptofs"
)

const (
	dirMode  = 0o755
	fileMode = 0o644
	linkMode = 0o777
	// Ciphertext metadata may live on a slow remote (rclone), so let the
	// kernel cache lookups briefly. All changes go through this mount, so the
	// kernel's view stays right; only edits made elsewhere (another computer
	// syncing the vault) show up with this delay.
	cacheTimeout = 5 * time.Second

	renameNoReplace = 0x1 // RENAME_NOREPLACE
)

type Options struct {
	// Name is shown as the filesystem source (e.g. in `mount` output).
	Name  string
	Debug bool
}

// Mount mounts cfs at mountpoint (read-only if cfs is) and returns the
// running server. server.Wait() returns once the filesystem is unmounted by
// any means (Unmount, `fusermount3 -u`, or the Nautilus eject button).
func Mount(cfs *cryptofs.FS, mountpoint string, opts Options) (*fuse.Server, error) {
	r := &root{cfs: cfs, inos: newInodes()}
	rootNode := newDirNode(r, cfs.RootEntry(), "")
	t := cacheTimeout
	name := opts.Name
	if name == "" {
		name = "cryptik"
	}
	var mopts []string
	if cfs.ReadOnly() {
		mopts = append(mopts, "ro")
	}
	return gofs.Mount(mountpoint, rootNode, &gofs.Options{
		MountOptions: fuse.MountOptions{
			FsName:  name,
			Name:    "cryptik", // shows as fuse.cryptik
			Options: mopts,
			Debug:   opts.Debug,
		},
		EntryTimeout:    &t,
		AttrTimeout:     &t,
		NegativeTimeout: &t,
		UID:             uint32(os.Getuid()),
		GID:             uint32(os.Getgid()),
	})
}

type root struct {
	cfs  *cryptofs.FS
	inos *inodes
}

// inodes hands out inode numbers per ciphertext node path. They follow
// renames and are dropped on delete, so a new file at an old path never
// reuses a live inode (go-fuse would treat the two as one file).
type inodes struct {
	mu     sync.Mutex
	byNode map[string]uint64
	next   uint64
}

func newInodes() *inodes { return &inodes{byNode: map[string]uint64{}, next: 2} } // 1 is the root

func (in *inodes) get(node string) uint64 {
	in.mu.Lock()
	defer in.mu.Unlock()
	ino, ok := in.byNode[node]
	if !ok {
		ino = in.next
		in.next++
		in.byNode[node] = ino
	}
	return ino
}

func (in *inodes) forget(node string) {
	in.mu.Lock()
	delete(in.byNode, node)
	in.mu.Unlock()
}

func (in *inodes) move(from, to string) {
	in.mu.Lock()
	if ino, ok := in.byNode[from]; ok {
		delete(in.byNode, from)
		in.byNode[to] = ino
	} else {
		delete(in.byNode, to)
	}
	in.mu.Unlock()
}

// errno maps library errors to FUSE errors and logs unexpected ones.
func errno(op string, err error) syscall.Errno {
	var en syscall.Errno
	switch {
	case err == nil:
		return 0
	case errors.As(err, &en):
		return en
	case errors.Is(err, fs.ErrNotExist):
		return syscall.ENOENT
	case errors.Is(err, fs.ErrExist):
		return syscall.EEXIST
	case errors.Is(err, fs.ErrPermission):
		return syscall.EACCES
	case errors.Is(err, cryptofs.ErrReadOnly):
		return syscall.EROFS
	case errors.Is(err, cryptofs.ErrLocked):
		return syscall.EIO // force-locked while in use; expected, not logged
	}
	// The error text names cleartext files, so it is only logged with -v:
	// the normal log ends up in the journal, which outlives the unlock.
	slog.Warn("I/O error in vault (run cryptikd -v for details)", "op", op)
	slog.Debug("I/O error in vault", "op", op, "err", err)
	return syscall.EIO
}

func fillAttr(out *fuse.Attr, info cryptofs.Info) {
	switch info.Kind {
	case cryptofs.KindDir:
		out.Mode = syscall.S_IFDIR | dirMode
	case cryptofs.KindSymlink:
		out.Mode = syscall.S_IFLNK | linkMode
	default:
		out.Mode = syscall.S_IFREG | fileMode
	}
	out.Size = uint64(info.Size)
	out.Blocks = (out.Size + 511) / 512
	m := info.ModTime
	out.SetTimes(&m, &m, &m)
}

func kindMode(k cryptofs.Kind) uint32 {
	switch k {
	case cryptofs.KindDir:
		return syscall.S_IFDIR
	case cryptofs.KindSymlink:
		return syscall.S_IFLNK
	}
	return syscall.S_IFREG
}

// entryNode is implemented by every node; its ciphertext entry changes when
// it is renamed.
type entryNode interface {
	getEntry() cryptofs.Entry
	setEntry(cryptofs.Entry)
}

type nodeBase struct {
	gofs.Inode
	r     *root
	mu    sync.Mutex
	entry cryptofs.Entry
}

func (n *nodeBase) getEntry() cryptofs.Entry {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.entry
}

func (n *nodeBase) setEntry(e cryptofs.Entry) {
	n.mu.Lock()
	n.entry = e
	n.mu.Unlock()
}

func (n *nodeBase) getattr(out *fuse.AttrOut) syscall.Errno {
	info, err := n.r.cfs.Stat(n.getEntry())
	if err != nil {
		return errno("getattr", err)
	}
	fillAttr(&out.Attr, info)
	return 0
}

// setattr applies size and mtime changes; mode and owner changes are
// accepted and ignored (the vault format stores neither), so tools like
// `cp -p` and editors that chmod their files keep working.
func (n *nodeBase) setattr(fh gofs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if size, ok := in.GetSize(); ok {
		var err error
		if h, isOurs := fh.(*fileHandle); isOurs && h != nil {
			err = h.f.Truncate(int64(size))
		} else {
			err = n.r.cfs.Truncate(n.getEntry(), int64(size))
		}
		if err != nil {
			return errno("truncate", err)
		}
	}
	if mtime, ok := in.GetMTime(); ok {
		if err := n.r.cfs.SetModTime(n.getEntry(), mtime); err != nil {
			return errno("utimens", err)
		}
	}
	return n.getattr(out)
}

type dirNode struct {
	nodeBase
	dirID string // never changes, even on rename
}

func newDirNode(r *root, e cryptofs.Entry, dirID string) *dirNode {
	return &dirNode{nodeBase: nodeBase{r: r, entry: e}, dirID: dirID}
}

var (
	_ gofs.NodeLookuper  = (*dirNode)(nil)
	_ gofs.NodeReaddirer = (*dirNode)(nil)
	_ gofs.NodeGetattrer = (*dirNode)(nil)
	_ gofs.NodeSetattrer = (*dirNode)(nil)
	_ gofs.NodeStatfser  = (*dirNode)(nil)
	_ gofs.NodeCreater   = (*dirNode)(nil)
	_ gofs.NodeMkdirer   = (*dirNode)(nil)
	_ gofs.NodeSymlinker = (*dirNode)(nil)
	_ gofs.NodeUnlinker  = (*dirNode)(nil)
	_ gofs.NodeRmdirer   = (*dirNode)(nil)
	_ gofs.NodeRenamer   = (*dirNode)(nil)
)

func (d *dirNode) Getattr(ctx context.Context, _ gofs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	return d.getattr(out)
}

func (d *dirNode) Setattr(ctx context.Context, fh gofs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	return d.setattr(fh, in, out)
}

func (d *dirNode) Readdir(ctx context.Context) (gofs.DirStream, syscall.Errno) {
	ents, err := d.r.cfs.ReadDir(d.dirID)
	if err != nil {
		return nil, errno("readdir", err)
	}
	list := make([]fuse.DirEntry, 0, len(ents))
	for _, e := range ents {
		list = append(list, fuse.DirEntry{Name: e.Name, Mode: kindMode(e.Kind), Ino: d.r.inos.get(e.Node)})
	}
	return gofs.NewListDirStream(list), 0
}

// child creates the inode for a resolved entry and fills out. dirID may be
// given for a directory just created; otherwise it is read when needed.
func (d *dirNode) child(ctx context.Context, e cryptofs.Entry, dirID string, out *fuse.EntryOut) (*gofs.Inode, syscall.Errno) {
	info, err := d.r.cfs.Stat(e)
	if err != nil {
		return nil, errno("stat "+e.Name, err)
	}
	fillAttr(&out.Attr, info)
	var node gofs.InodeEmbedder
	switch info.Kind {
	case cryptofs.KindDir:
		if dirID == "" {
			if dirID, err = d.r.cfs.DirID(e); err != nil {
				return nil, errno("dirid "+e.Name, err)
			}
		}
		node = newDirNode(d.r, e, dirID)
	case cryptofs.KindSymlink:
		node = &linkNode{nodeBase: nodeBase{r: d.r, entry: e}}
	default:
		node = &fileNode{nodeBase: nodeBase{r: d.r, entry: e}}
	}
	return d.NewInode(ctx, node, gofs.StableAttr{Mode: kindMode(info.Kind), Ino: d.r.inos.get(e.Node)}), 0
}

func (d *dirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*gofs.Inode, syscall.Errno) {
	e, err := d.r.cfs.Lookup(d.dirID, name)
	if err != nil {
		return nil, errno("lookup "+name, err)
	}
	return d.child(ctx, e, "", out)
}

func (d *dirNode) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (*gofs.Inode, gofs.FileHandle, uint32, syscall.Errno) {
	e, f, err := d.r.cfs.Create(d.dirID, name)
	if err != nil {
		return nil, nil, 0, errno("create "+name, err)
	}
	d.r.inos.forget(e.Node) // a new file never reuses an old inode number
	ino, en := d.child(ctx, e, "", out)
	if en != 0 {
		f.Close()
		return nil, nil, 0, en
	}
	return ino, &fileHandle{f: f}, 0, 0
}

func (d *dirNode) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*gofs.Inode, syscall.Errno) {
	e, id, err := d.r.cfs.Mkdir(d.dirID, name)
	if err != nil {
		return nil, errno("mkdir "+name, err)
	}
	d.r.inos.forget(e.Node)
	return d.child(ctx, e, id, out)
}

func (d *dirNode) Symlink(ctx context.Context, target, name string, out *fuse.EntryOut) (*gofs.Inode, syscall.Errno) {
	e, err := d.r.cfs.Symlink(d.dirID, name, target)
	if err != nil {
		return nil, errno("symlink "+name, err)
	}
	d.r.inos.forget(e.Node)
	return d.child(ctx, e, "", out)
}

func (d *dirNode) Unlink(ctx context.Context, name string) syscall.Errno {
	e, err := d.r.cfs.Lookup(d.dirID, name)
	if err != nil {
		return errno("unlink "+name, err)
	}
	if err := d.r.cfs.Remove(d.dirID, name); err != nil {
		return errno("unlink "+name, err)
	}
	d.r.inos.forget(e.Node)
	return 0
}

func (d *dirNode) Rmdir(ctx context.Context, name string) syscall.Errno {
	e, err := d.r.cfs.Lookup(d.dirID, name)
	if err != nil {
		return errno("rmdir "+name, err)
	}
	if err := d.r.cfs.Rmdir(d.dirID, name); err != nil {
		return errno("rmdir "+name, err)
	}
	d.r.inos.forget(e.Node)
	return 0
}

func (d *dirNode) Rename(ctx context.Context, name string, newParent gofs.InodeEmbedder, newName string, flags uint32) syscall.Errno {
	if flags&^renameNoReplace != 0 {
		return syscall.EINVAL // RENAME_EXCHANGE / RENAME_WHITEOUT: not supported
	}
	np, ok := newParent.(*dirNode)
	if !ok {
		return syscall.EXDEV
	}
	src, err := d.r.cfs.Lookup(d.dirID, name)
	if err != nil {
		return errno("rename "+name, err)
	}
	moved, err := d.r.cfs.Rename(d.dirID, name, np.dirID, newName, flags&renameNoReplace != 0)
	if err != nil {
		return errno("rename "+name, err)
	}
	d.r.inos.move(src.Node, moved.Node)
	// go-fuse moves the inode in its tree after we return; update the
	// node's own idea of where its ciphertext lives.
	if child := d.GetChild(name); child != nil {
		if en, ok := child.Operations().(entryNode); ok {
			en.setEntry(moved)
		}
	}
	return 0
}

func (d *dirNode) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	var st syscall.Statfs_t
	if err := syscall.Statfs(d.r.cfs.Vault().Dir, &st); err != nil {
		return errno("statfs", err)
	}
	out.FromStatfsT(&st)
	return 0
}

type fileNode struct {
	nodeBase
}

var (
	_ gofs.NodeOpener    = (*fileNode)(nil)
	_ gofs.NodeGetattrer = (*fileNode)(nil)
	_ gofs.NodeSetattrer = (*fileNode)(nil)
)

func (f *fileNode) Getattr(ctx context.Context, fh gofs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	// Use the open descriptor when we have one: the ciphertext path may no
	// longer refer to this file after it was unlinked or renamed over.
	if h, ok := fh.(*fileHandle); ok && h != nil && h.f != nil {
		info, err := h.f.Stat()
		if err != nil {
			return errno("getattr", err)
		}
		fillAttr(&out.Attr, info)
		return 0
	}
	return f.getattr(out)
}

func (f *fileNode) Setattr(ctx context.Context, fh gofs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if h, ok := fh.(*fileHandle); ok && h != nil && h.f != nil {
		if size, ok := in.GetSize(); ok {
			if err := h.f.Truncate(int64(size)); err != nil {
				return errno("truncate", err)
			}
		}
		if mtime, ok := in.GetMTime(); ok {
			if err := h.f.SetModTime(mtime); err != nil {
				return errno("utimens", err)
			}
		}
		info, err := h.f.Stat()
		if err != nil {
			return errno("getattr", err)
		}
		fillAttr(&out.Attr, info)
		return 0
	}
	return f.setattr(fh, in, out)
}

func (f *fileNode) Open(ctx context.Context, flags uint32) (gofs.FileHandle, uint32, syscall.Errno) {
	writable := flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_TRUNC|syscall.O_APPEND) != 0
	e := f.getEntry()
	file, err := f.r.cfs.Open(e, writable)
	if err != nil {
		return nil, 0, errno("open "+e.Name, err)
	}
	if flags&syscall.O_TRUNC != 0 {
		if err := file.Truncate(0); err != nil {
			file.Close()
			return nil, 0, errno("truncate "+e.Name, err)
		}
	}
	return &fileHandle{f: file}, 0, 0
}

type fileHandle struct {
	f *cryptofs.File
}

var (
	_ gofs.FileReader   = (*fileHandle)(nil)
	_ gofs.FileWriter   = (*fileHandle)(nil)
	_ gofs.FileFlusher  = (*fileHandle)(nil)
	_ gofs.FileFsyncer  = (*fileHandle)(nil)
	_ gofs.FileReleaser = (*fileHandle)(nil)
)

func (h *fileHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	n, err := h.f.ReadAt(dest, off)
	if err != nil && err != io.EOF {
		return nil, errno("read", err)
	}
	return fuse.ReadResultData(dest[:n]), 0
}

func (h *fileHandle) Write(ctx context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	n, err := h.f.WriteAt(data, off)
	if err != nil {
		return uint32(n), errno("write", err)
	}
	return uint32(n), 0
}

// Flush runs on every close(2) of a descriptor; writing out here means the
// data reaches the vault folder (and rclone) as soon as a program closes it.
func (h *fileHandle) Flush(ctx context.Context) syscall.Errno {
	return errno("flush", h.f.Flush())
}

func (h *fileHandle) Fsync(ctx context.Context, flags uint32) syscall.Errno {
	return errno("fsync", h.f.Sync())
}

func (h *fileHandle) Release(ctx context.Context) syscall.Errno {
	return errno("release", h.f.Close())
}

type linkNode struct {
	nodeBase
}

var (
	_ gofs.NodeReadlinker = (*linkNode)(nil)
	_ gofs.NodeGetattrer  = (*linkNode)(nil)
	_ gofs.NodeSetattrer  = (*linkNode)(nil)
)

func (l *linkNode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	t, err := l.r.cfs.Readlink(l.getEntry())
	if err != nil {
		return nil, errno("readlink", err)
	}
	return []byte(t), 0
}

func (l *linkNode) Getattr(ctx context.Context, _ gofs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	return l.getattr(out)
}

func (l *linkNode) Setattr(ctx context.Context, fh gofs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	return l.getattr(out) // symlink times/modes aren't stored; accept and ignore
}
