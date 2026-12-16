// Command gotool is cryptik's side of the interoperability test against
// Cryptomator's own library (see interop/run.sh). It uses the cryptofs
// package directly, so it needs no FUSE.
//
//	gotool gentree <dir>                        write the test tree
//	gotool create  <vault> <password> <combo>   new vault (SIV_GCM | SIV_CTRMAC)
//	gotool import  <vault> <password> <srcdir>  copy a plain tree into the vault
//	gotool dump    <vault> <password>           list the vault (d/f/l lines)
//	gotool dumpdir <dir>                        list a plain folder, same format
//	gotool mutate  <vault> <password> <mirror>  apply the same edits to both
//	gotool passwd  <vault> <old> <new>          change the password
//	gotool conflicts <vault> <password>         add sync-conflict copies (no listing)
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/tneilc/cryptik/internal/cryptofs"
	"github.com/tneilc/cryptik/internal/vault"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gotool:", err)
		os.Exit(1)
	}
}

func run(a []string) error {
	if len(a) == 0 {
		return fmt.Errorf("no command")
	}
	switch a[0] {
	case "gentree":
		return genTree(a[1])
	case "create":
		return vault.Create(a[1], []byte(a[2]), vault.CreateOptions{CipherCombo: a[3]})
	case "dumpdir":
		return dumpDir(a[1])
	case "passwd":
		return vault.ChangePassword(a[1], []byte(a[2]), []byte(a[3]))
	}
	v, err := vault.Open(a[1], []byte(a[2]))
	if err != nil {
		return err
	}
	fsys := cryptofs.New(v, false)
	defer fsys.Close()
	switch a[0] {
	case "import":
		return importTree(fsys, a[3])
	case "dump":
		return dumpVault(fsys, "", vault.RootDirID)
	case "mutate":
		return mutate(&vaultTree{fsys}, &dirTree{a[3]})
	case "conflicts":
		return makeConflicts(fsys)
	}
	return fmt.Errorf("unknown command %q", a[0])
}

func data(seed, n int) []byte {
	r := rand.New(rand.NewPCG(uint64(seed), uint64(n)))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// --- test tree -------------------------------------------------------------

const cs = vault.CleartextChunkSize

var (
	longName  = strings.Repeat("a fairly long file name ", 10) + ".txt" // > shortening threshold once encrypted
	longDir   = strings.Repeat("a long folder name ", 12)
	maxName   = strings.Repeat("x", 250)
	unicode   = "Ünïcödé – 日本語 – emoji 🔐.md"
	weirdName = "weird #%&'()+,;=@[]{}~ name.txt"
)

func genTree(dir string) error {
	files := map[string][]byte{
		"empty":                    nil,
		"one-byte":                 {'x'},
		"chunk-minus-one":          data(1, cs-1),
		"chunk-exact":              data(2, cs),
		"chunk-plus-one":           data(3, cs+1),
		"big.bin":                  data(4, 1<<20+12345),
		"plain.txt":                []byte("hello from the test tree\n"),
		"delete-me":                []byte("bye"),
		"small":                    []byte("small file"),
		longName:                   data(5, 5000),
		maxName:                    []byte("max length name"),
		unicode:                    []byte("unicode"),
		weirdName:                  []byte("weird"),
		"nested/a/b/c/deep.txt":    []byte("deep"),
		"nested/a/sibling.bin":     data(6, 3*cs),
		longDir + "/inside.txt":    []byte("inside a long-named folder"),
		longDir + "/" + longName:   []byte("long in long"),
		"to-be-moved/file.txt":     []byte("moving with my folder"),
		"to-be-moved/sub/more.txt": []byte("more"),
	}
	for name, b := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return err
		}
	}
	for _, d := range []string{"empty-dir", "rmdir-me"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return err
		}
	}
	links := map[string]string{"link-rel": "nested/a/b/c/deep.txt", "nested/link-up": "../plain.txt", "dangling": "does/not/exist"}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// --- dumps -----------------------------------------------------------------

func hashOf(r io.Reader) (int64, string, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	return n, hex.EncodeToString(h.Sum(nil)), err
}

func dumpDir(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			fmt.Printf("l %s -> %s\n", rel, t)
		case d.IsDir():
			fmt.Printf("d %s\n", rel)
		default:
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			n, h, err := hashOf(f)
			f.Close()
			if err != nil {
				return err
			}
			fmt.Printf("f %s %d %s\n", rel, n, h)
		}
		return nil
	})
}

func dumpVault(fsys *cryptofs.FS, prefix, dirID string) error {
	ents, err := fsys.ReadDir(dirID)
	if err != nil {
		return err
	}
	for _, e := range ents {
		rel := path.Join(prefix, e.Name)
		info, err := fsys.Stat(e)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		switch info.Kind {
		case cryptofs.KindDir:
			fmt.Printf("d %s\n", rel)
			id, err := fsys.DirID(e)
			if err != nil {
				return err
			}
			if err := dumpVault(fsys, rel, id); err != nil {
				return err
			}
		case cryptofs.KindSymlink:
			t, err := fsys.Readlink(e)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			fmt.Printf("l %s -> %s\n", rel, t)
		default:
			f, err := fsys.Open(e, false)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			n, h, err := hashOf(io.NewSectionReader(f, 0, f.Size()))
			f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			if n != info.Size {
				return fmt.Errorf("%s: stat size %d but read %d bytes", rel, info.Size, n)
			}
			fmt.Printf("f %s %d %s\n", rel, n, h)
		}
	}
	return nil
}

// --- import ----------------------------------------------------------------

func importTree(fsys *cryptofs.FS, src string) error {
	ids := map[string]string{".": vault.RootDirID}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == src {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		parent := ids[filepath.Dir(rel)]
		name := filepath.Base(rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			_, err = fsys.Symlink(parent, name, t)
			return err
		case d.IsDir():
			_, id, err := fsys.Mkdir(parent, name)
			ids[rel] = id
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		_, f, err := fsys.Create(parent, name)
		if err != nil {
			return err
		}
		// Write in uneven pieces, back to front, to exercise the chunk logic.
		for end := len(b); end > 0; {
			start := max(0, end-7919)
			if _, err := f.WriteAt(b[start:end], int64(start)); err != nil {
				f.Close()
				return err
			}
			end = start
		}
		return f.Close()
	})
}

// --- mutate: the same edits on the vault and on a plain mirror -------------

type tree interface {
	writeAt(p string, off int64, b []byte) error
	truncate(p string, size int64) error
	create(p string, b []byte) error
	rename(from, to string) error
	remove(p string) error
	mkdir(p string) error
	rmdir(p string) error
	symlink(p, target string) error
}

func mutate(trees ...tree) error {
	type op struct {
		name string
		do   func(t tree) error
	}
	ops := []op{
		{"rename short->long", func(t tree) error { return t.rename("plain.txt", "renamed "+longName) }},
		{"rename long->short across dirs", func(t tree) error { return t.rename(longName, "nested/a/was-long.txt") }},
		{"rename long->long", func(t tree) error { return t.rename(longDir+"/"+longName, longDir+"/other "+longName) }},
		{"move dir with contents to long name", func(t tree) error { return t.rename("to-be-moved", "nested/"+longDir) }},
		{"rename long dir to short", func(t tree) error { return t.rename(longDir, "was-long-dir") }},
		{"rename symlink", func(t tree) error { return t.rename("link-rel", "nested/link-moved") }},
		{"replace file by rename", func(t tree) error { return t.rename("one-byte", "small") }},
		{"write across chunk boundary", func(t tree) error { return t.writeAt("chunk-plus-one", cs-3, []byte("ACROSS")) }},
		{"write past end (hole)", func(t tree) error { return t.writeAt("chunk-exact", 3*cs+100, []byte("after a hole")) }},
		{"overwrite middle of big", func(t tree) error { return t.writeAt("big.bin", 500000, data(7, 100000)) }},
		{"truncate down", func(t tree) error { return t.truncate("nested/a/sibling.bin", cs+17) }},
		{"truncate up", func(t tree) error { return t.truncate("empty", 2*cs+5) }},
		{"truncate to zero", func(t tree) error { return t.truncate("chunk-minus-one", 0) }},
		{"delete", func(t tree) error { return t.remove("delete-me") }},
		{"rmdir", func(t tree) error { return t.rmdir("rmdir-me") }},
		{"mkdir", func(t tree) error { return t.mkdir("made-by-cryptik") }},
		{"create", func(t tree) error { return t.create("made-by-cryptik/new.bin", data(8, 2*cs+999)) }},
		{"create long", func(t tree) error { return t.create("made-by-cryptik/"+longName, []byte("new long")) }},
		{"symlink", func(t tree) error { return t.symlink("made-by-cryptik/ln", "../big.bin") }},
	}
	for _, o := range ops {
		for _, t := range trees {
			if err := o.do(t); err != nil {
				return fmt.Errorf("%s (%T): %w", o.name, t, err)
			}
		}
	}
	return nil
}

type dirTree struct{ root string }

func (d *dirTree) p(rel string) string { return filepath.Join(d.root, rel) }

func (d *dirTree) writeAt(p string, off int64, b []byte) error {
	f, err := os.OpenFile(d.p(p), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, off)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
func (d *dirTree) truncate(p string, size int64) error { return os.Truncate(d.p(p), size) }
func (d *dirTree) create(p string, b []byte) error     { return os.WriteFile(d.p(p), b, 0o644) }
func (d *dirTree) rename(from, to string) error        { return os.Rename(d.p(from), d.p(to)) }
func (d *dirTree) remove(p string) error               { return os.Remove(d.p(p)) }
func (d *dirTree) mkdir(p string) error                { return os.Mkdir(d.p(p), 0o755) }
func (d *dirTree) rmdir(p string) error                { return os.Remove(d.p(p)) }
func (d *dirTree) symlink(p, target string) error      { return os.Symlink(target, d.p(p)) }

type vaultTree struct{ fs *cryptofs.FS }

// parent resolves the directory ID of p's parent and p's base name.
func (v *vaultTree) parent(p string) (string, string, error) {
	_, id, err := v.fs.Resolve(path.Dir(p))
	return id, path.Base(p), err
}

func (v *vaultTree) open(p string) (*cryptofs.File, error) {
	e, _, err := v.fs.Resolve(p)
	if err != nil {
		return nil, err
	}
	return v.fs.Open(e, true)
}

func (v *vaultTree) writeAt(p string, off int64, b []byte) error {
	f, err := v.open(p)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, off)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (v *vaultTree) truncate(p string, size int64) error {
	e, _, err := v.fs.Resolve(p)
	if err != nil {
		return err
	}
	return v.fs.Truncate(e, size)
}

func (v *vaultTree) create(p string, b []byte) error {
	id, name, err := v.parent(p)
	if err != nil {
		return err
	}
	_, f, err := v.fs.Create(id, name)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, 0)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (v *vaultTree) rename(from, to string) error {
	fid, fname, err := v.parent(from)
	if err != nil {
		return err
	}
	tid, tname, err := v.parent(to)
	if err != nil {
		return err
	}
	_, err = v.fs.Rename(fid, fname, tid, tname, false)
	return err
}

func (v *vaultTree) remove(p string) error {
	id, name, err := v.parent(p)
	if err != nil {
		return err
	}
	return v.fs.Remove(id, name)
}

func (v *vaultTree) mkdir(p string) error {
	id, name, err := v.parent(p)
	if err != nil {
		return err
	}
	_, _, err = v.fs.Mkdir(id, name)
	return err
}

func (v *vaultTree) rmdir(p string) error {
	id, name, err := v.parent(p)
	if err != nil {
		return err
	}
	return v.fs.Rmdir(id, name)
}

func (v *vaultTree) symlink(p, target string) error {
	id, name, err := v.parent(p)
	if err != nil {
		return err
	}
	_, err = v.fs.Symlink(id, name, target)
	return err
}

// --- sync conflicts --------------------------------------------------------

// makeConflicts copies ciphertext nodes the way sync tools do when two
// devices change the same file, without listing any folder (listing would
// resolve them). Shortened (.c9s) names are left out: Cryptomator doesn't
// resolve those.
func makeConflicts(fsys *cryptofs.FS) error {
	copies := []struct {
		path, suffix string
		dropOriginal bool
	}{
		{"plain.txt", " (1)", false},
		{"small", " (Conflict 2026-12-16 1043)", false},
		{"big.bin", "-conflict", false},
		{"chunk-exact", "_conflict-2026", false},
		{unicode, " (1)", false},
		{"one-byte", " (1)", true}, // only the copy is left
		{"nested", " (1)", false},  // a duplicate of the same folder
		{"link-rel", " (1)", false},
		{"nested/a/sibling.bin", " (2)", false},
	}
	for _, c := range copies {
		e, _, err := fsys.Resolve(c.path)
		if err != nil {
			return fmt.Errorf("%s: %w", c.path, err)
		}
		ext := filepath.Ext(e.Node)
		dst := strings.TrimSuffix(e.Node, ext) + c.suffix + ext
		if err := copyPath(e.Node, dst); err != nil {
			return err
		}
		if c.dropOriginal {
			if err := os.RemoveAll(e.Node); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyPath(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o600)
	})
}
