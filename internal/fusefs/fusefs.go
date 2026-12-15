// Package fusefs exposes a cryptofs.FS as a read-only FUSE filesystem.
package fusefs

import (
	"context"
	"errors"
	"hash/fnv"
	"io"
	"io/fs"
	"log"
	"os"
	"syscall"
	"time"

	gofs "github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/tneilc/cryptik/internal/cryptofs"
	"github.com/tneilc/cryptik/internal/vault"
)

const (
	dirMode  = 0o755
	fileMode = 0o644
	linkMode = 0o777
	// Ciphertext metadata may live on a slow remote (rclone), so let the
	// kernel cache lookups briefly. Read-only, so staleness is harmless.
	cacheTimeout = 5 * time.Second
)

// Options configures Mount.
type Options struct {
	// Name is shown as the filesystem source (e.g. in `mount` output).
	Name  string
	Debug bool
}

// Mount mounts cfs read-only at mountpoint and returns the running server.
// Call server.Unmount() to lock; server.Wait() returns once the filesystem
// is unmounted by any means (including `fusermount3 -u` or the Nautilus
// eject button).
func Mount(cfs *cryptofs.FS, mountpoint string, opts Options) (*fuse.Server, error) {
	root := &dirNode{cfs: cfs, dirID: vault.RootDirID, node: cfs.Vault().DataPath(vault.RootDirID)}
	t := cacheTimeout
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	name := opts.Name
	if name == "" {
		name = "cryptik"
	}
	return gofs.Mount(mountpoint, root, &gofs.Options{
		MountOptions: fuse.MountOptions{
			FsName:  name,
			Name:    "cryptik", // shows as fuse.cryptik
			Options: []string{"ro"},
			Debug:   opts.Debug,
		},
		EntryTimeout:    &t,
		AttrTimeout:     &t,
		NegativeTimeout: &t,
		UID:             uid,
		GID:             gid,
	})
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
	case errors.Is(err, fs.ErrPermission):
		return syscall.EACCES
	case errors.Is(err, cryptofs.ErrLocked):
		return syscall.EIO // force-locked while in use; expected, not logged
	}
	log.Printf("%s: %v", op, err)
	return syscall.EIO
}

// inode derives a stable inode number from the ciphertext node path, so the
// same file keeps its number across lookups.
func inode(node string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(node))
	ino := h.Sum64()
	if ino < 2 { // 0 is invalid, 1 is the root
		ino += 2
	}
	return ino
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

// --- directories ---------------------------------------------------------

type dirNode struct {
	gofs.Inode
	cfs   *cryptofs.FS
	dirID string
	node  string // ciphertext node (for mtime); for the root, its data dir
}

var (
	_ gofs.NodeLookuper  = (*dirNode)(nil)
	_ gofs.NodeReaddirer = (*dirNode)(nil)
	_ gofs.NodeGetattrer = (*dirNode)(nil)
	_ gofs.NodeStatfser  = (*dirNode)(nil)
)

func (d *dirNode) Getattr(ctx context.Context, _ gofs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	st, err := os.Stat(d.node)
	if err != nil {
		return errno("getattr", err)
	}
	fillAttr(&out.Attr, cryptofs.Info{Kind: cryptofs.KindDir, ModTime: st.ModTime()})
	return 0
}

func (d *dirNode) Readdir(ctx context.Context) (gofs.DirStream, syscall.Errno) {
	ents, err := d.cfs.ReadDir(d.dirID)
	if err != nil {
		return nil, errno("readdir", err)
	}
	list := make([]fuse.DirEntry, 0, len(ents))
	for _, e := range ents {
		list = append(list, fuse.DirEntry{Name: e.Name, Mode: kindMode(e.Kind), Ino: inode(e.Node)})
	}
	return gofs.NewListDirStream(list), 0
}

func (d *dirNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*gofs.Inode, syscall.Errno) {
	e, err := d.cfs.Lookup(d.dirID, name)
	if err != nil {
		return nil, errno("lookup "+name, err)
	}
	info, err := d.cfs.Stat(e)
	if err != nil {
		return nil, errno("stat "+name, err)
	}
	fillAttr(&out.Attr, info)

	var child gofs.InodeEmbedder
	switch info.Kind {
	case cryptofs.KindDir:
		id, err := d.cfs.DirID(e)
		if err != nil {
			return nil, errno("dirid "+name, err)
		}
		child = &dirNode{cfs: d.cfs, dirID: id, node: e.Node}
	case cryptofs.KindSymlink:
		child = &linkNode{cfs: d.cfs, entry: e}
	default:
		child = &fileNode{cfs: d.cfs, entry: e}
	}
	return d.NewInode(ctx, child, gofs.StableAttr{Mode: kindMode(info.Kind), Ino: inode(e.Node)}), 0
}

// Statfs reports the free space of the storage holding the vault.
func (d *dirNode) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	var st syscall.Statfs_t
	if err := syscall.Statfs(d.cfs.Vault().Dir, &st); err != nil {
		return errno("statfs", err)
	}
	out.FromStatfsT(&st)
	return 0
}

// --- files ---------------------------------------------------------------

type fileNode struct {
	gofs.Inode
	cfs   *cryptofs.FS
	entry cryptofs.Entry
}

var (
	_ gofs.NodeOpener    = (*fileNode)(nil)
	_ gofs.NodeGetattrer = (*fileNode)(nil)
)

func (f *fileNode) Getattr(ctx context.Context, _ gofs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	info, err := f.cfs.Stat(f.entry)
	if err != nil {
		return errno("getattr", err)
	}
	fillAttr(&out.Attr, info)
	return 0
}

func (f *fileNode) Open(ctx context.Context, flags uint32) (gofs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_TRUNC|syscall.O_APPEND) != 0 {
		return nil, 0, syscall.EROFS
	}
	file, err := f.cfs.Open(f.entry)
	if err != nil {
		return nil, 0, errno("open "+f.entry.Name, err)
	}
	return &fileHandle{f: file}, 0, 0
}

type fileHandle struct {
	f *cryptofs.File
}

var (
	_ gofs.FileReader   = (*fileHandle)(nil)
	_ gofs.FileReleaser = (*fileHandle)(nil)
)

func (h *fileHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	n, err := h.f.ReadAt(dest, off)
	if err != nil && err != io.EOF {
		return nil, errno("read", err)
	}
	return fuse.ReadResultData(dest[:n]), 0
}

func (h *fileHandle) Release(ctx context.Context) syscall.Errno {
	return errno("release", h.f.Close())
}

// --- symlinks ------------------------------------------------------------

type linkNode struct {
	gofs.Inode
	cfs   *cryptofs.FS
	entry cryptofs.Entry
}

var (
	_ gofs.NodeReadlinker = (*linkNode)(nil)
	_ gofs.NodeGetattrer  = (*linkNode)(nil)
)

func (l *linkNode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	t, err := l.cfs.Readlink(l.entry)
	if err != nil {
		return nil, errno("readlink", err)
	}
	return []byte(t), 0
}

func (l *linkNode) Getattr(ctx context.Context, _ gofs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	info, err := l.cfs.Stat(l.entry)
	if err != nil {
		return errno("getattr", err)
	}
	fillAttr(&out.Attr, info)
	return 0
}
