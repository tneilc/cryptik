package cryptofs

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

const cs = vault.CleartextChunkSize

func emptyFS(t *testing.T, combo string) *FS {
	b := newBuilder(t, combo)
	return New(b.v, false)
}

func forCombos(t *testing.T, f func(t *testing.T, fsys *FS)) {
	for _, c := range []string{vault.CipherComboGCM, vault.CipherComboCTRMAC} {
		t.Run(c, func(t *testing.T) { f(t, emptyFS(t, c)) })
	}
}

func readAll(t *testing.T, fsys *FS, p string) []byte {
	t.Helper()
	e, _, err := fsys.Resolve(p)
	if err != nil {
		t.Fatalf("resolve %s: %v", p, err)
	}
	f, err := fsys.Open(e, false)
	if err != nil {
		t.Fatalf("open %s: %v", p, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.NewSectionReader(f, 0, f.Size()))
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return b
}

func writeFile(t *testing.T, fsys *FS, dirID, name string, data []byte) {
	t.Helper()
	_, f, err := fsys.Create(dirID, name)
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func listNames(t *testing.T, fsys *FS, dirID string) []string {
	t.Helper()
	ents, err := fsys.ReadDir(dirID)
	if err != nil {
		t.Fatal(err)
	}
	return names(ents)
}

func TestCreateWriteRead(t *testing.T) {
	forCombos(t, func(t *testing.T, fsys *FS) {
		for _, n := range []int{0, 1, cs - 1, cs, cs + 1, 5*cs + 123} {
			data := randomData(n)
			name := "f" + string(rune('a'+n%26)) + strings.Repeat("x", n%7)
			writeFile(t, fsys, vault.RootDirID, name, data)
			if got := readAll(t, fsys, name); !bytes.Equal(got, data) {
				t.Fatalf("size %d: read back differs", n)
			}
			e, _, _ := fsys.Resolve(name)
			if info, _ := fsys.Stat(e); info.Size != int64(n) {
				t.Fatalf("size %d: stat says %d", n, info.Size)
			}
			// On-disk size must match what Cryptomator expects for n bytes.
			st, _ := os.Stat(e.contentPath())
			if sz, err := vault.CleartextSize(fsys.v.Content, st.Size()); err != nil || sz != int64(n) {
				t.Fatalf("size %d: ciphertext implies %d, %v", n, sz, err)
			}
		}
	})
}

// TestRandomWrites checks the chunk read-modify-write logic against a plain
// byte slice, through random writes, holes, truncates and flushes.
func TestRandomWrites(t *testing.T) {
	forCombos(t, func(t *testing.T, fsys *FS) {
		r := rand.New(rand.NewPCG(42, 42))
		_, f, err := fsys.Create(vault.RootDirID, "model.bin")
		if err != nil {
			t.Fatal(err)
		}
		var model []byte
		check := func(step int, what string) {
			t.Helper()
			if f.Size() != int64(len(model)) {
				t.Fatalf("step %d (%s): size %d, want %d", step, what, f.Size(), len(model))
			}
			got := make([]byte, len(model))
			n, err := f.ReadAt(got, 0)
			if n != len(model) || (err != nil && err != io.EOF) || !bytes.Equal(got, model) {
				t.Fatalf("step %d (%s): content differs (n=%d err=%v)", step, what, n, err)
			}
		}
		for step := range 400 {
			switch op := r.IntN(10); {
			case op < 6: // write somewhere, sometimes past the end
				off := r.IntN(len(model) + 3*cs)
				data := randomData(r.IntN(3 * cs))
				if _, err := f.WriteAt(data, int64(off)); err != nil {
					t.Fatal(err)
				}
				if end := off + len(data); end > len(model) {
					model = append(model, make([]byte, end-len(model))...)
				}
				copy(model[off:], data)
				check(step, "write")
			case op < 8: // truncate down or up
				size := r.IntN(len(model) + 2*cs + 1)
				if err := f.Truncate(int64(size)); err != nil {
					t.Fatal(err)
				}
				if size < len(model) {
					model = model[:size]
				} else {
					model = append(model, make([]byte, size-len(model))...)
				}
				check(step, "truncate")
			case op < 9:
				if err := f.Flush(); err != nil {
					t.Fatal(err)
				}
				check(step, "flush")
			default: // close and reopen: verify what is on disk
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				if got := readAll(t, fsys, "model.bin"); !bytes.Equal(got, model) {
					t.Fatalf("step %d: on-disk content differs", step)
				}
				e, _, _ := fsys.Resolve("model.bin")
				if f, err = fsys.Open(e, true); err != nil {
					t.Fatal(err)
				}
				check(step, "reopen")
			}
		}
		f.Close()
		if got := readAll(t, fsys, "model.bin"); !bytes.Equal(got, model) {
			t.Fatal("final on-disk content differs")
		}
	})
}

func TestSharedHandles(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	_, w, err := fsys.Create(vault.RootDirID, "shared")
	if err != nil {
		t.Fatal(err)
	}
	e, _, _ := fsys.Resolve("shared")
	r, err := fsys.Open(e, false)
	if err != nil {
		t.Fatal(err)
	}
	w.WriteAt([]byte("unflushed"), 0)
	buf := make([]byte, 9)
	if n, _ := r.ReadAt(buf, 0); string(buf[:n]) != "unflushed" {
		t.Fatalf("reader sees %q", buf[:n])
	}
	if info, _ := fsys.Stat(e); info.Size != 9 {
		t.Fatalf("stat size %d before flush", info.Size)
	}
	if _, err := r.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("read-only handle wrote")
	}
	w.Close()
	r.Close()
	// A read-only open followed by a writable one upgrades the descriptor.
	r, _ = fsys.Open(e, false)
	w, err = fsys.Open(e, true)
	if err != nil {
		t.Fatal(err)
	}
	w.WriteAt([]byte("U"), 0)
	w.Close()
	r.Close()
	if got := readAll(t, fsys, "shared"); string(got) != "Unflushed" {
		t.Fatalf("got %q", got)
	}
}

func TestCreateErrors(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "a", []byte("1"))
	if _, _, err := fsys.Create(vault.RootDirID, "a"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("duplicate create: %v", err)
	}
	if _, _, err := fsys.Mkdir(vault.RootDirID, "a"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("mkdir over file: %v", err)
	}
	for _, bad := range []string{"", ".", "..", "a/b", "nul\x00", strings.Repeat("n", 256)} {
		if _, _, err := fsys.Create(vault.RootDirID, bad); err == nil {
			t.Errorf("created %q", bad)
		}
	}
	if _, _, err := fsys.Create(vault.RootDirID, strings.Repeat("n", 255)); err != nil {
		t.Errorf("255-byte name: %v", err)
	}
}

func TestMkdirRmdir(t *testing.T) {
	forCombos(t, func(t *testing.T, fsys *FS) {
		e, id, err := fsys.Mkdir(vault.RootDirID, "docs")
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := fsys.DirID(e); got != id {
			t.Fatalf("DirID %q != %q", got, id)
		}
		// Backup file holds the encrypted dir ID, like Cryptomator writes it.
		ct, err := os.ReadFile(filepath.Join(fsys.v.DataPath(id), vault.DirIDBackup))
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := fsys.v.DecryptContent(ct); err != nil || string(pt) != id {
			t.Fatalf("dirid.c9r = %q, %v", pt, err)
		}
		writeFile(t, fsys, id, "inner.txt", []byte("hi"))
		if got := readAll(t, fsys, "docs/inner.txt"); string(got) != "hi" {
			t.Fatalf("got %q", got)
		}
		if err := fsys.Rmdir(vault.RootDirID, "docs"); !errors.Is(err, syscall.ENOTEMPTY) {
			t.Fatalf("rmdir non-empty: %v", err)
		}
		if err := fsys.Remove(id, "inner.txt"); err != nil {
			t.Fatal(err)
		}
		if err := fsys.Rmdir(vault.RootDirID, "docs"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(fsys.v.DataPath(id)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("data dir left behind: %v", err)
		}
		if names := listNames(t, fsys, vault.RootDirID); len(names) != 0 {
			t.Errorf("root not empty: %q", names)
		}
		if err := fsys.Remove(vault.RootDirID, "docs"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("remove gone dir: %v", err)
		}
	})
}

func TestRmdirKeepsUnreadableFiles(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	_, id, _ := fsys.Mkdir(vault.RootDirID, "d")
	junk := filepath.Join(fsys.v.DataPath(id), "something (conflict).c9r")
	os.WriteFile(junk, []byte("x"), 0o600)
	if err := fsys.Rmdir(vault.RootDirID, "d"); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(junk); err != nil {
		t.Fatal("unreadable file was deleted")
	}
	if _, _, err := fsys.Resolve("d"); err != nil {
		t.Fatalf("directory damaged: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fsys.v.DataPath(id), vault.DirIDBackup)); err != nil {
		t.Fatal("dirid.c9r not restored")
	}
}

func TestSymlinkCreate(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	if _, err := fsys.Symlink(vault.RootDirID, "ln", "../somewhere/else"); err != nil {
		t.Fatal(err)
	}
	e, _, _ := fsys.Resolve("ln")
	if target, err := fsys.Readlink(e); err != nil || target != "../somewhere/else" {
		t.Fatalf("Readlink = %q, %v", target, err)
	}
	if err := fsys.Remove(vault.RootDirID, "ln"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fsys.Resolve("ln"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("symlink still there")
	}
}

var long1 = strings.Repeat("long name one ", 12)
var long2 = strings.Repeat("long name two ", 12)

// TestRenameForms covers every plain/shortened combination for files,
// directories and symlinks, across directories.
func TestRenameForms(t *testing.T) {
	forCombos(t, func(t *testing.T, fsys *FS) {
		_, sub, _ := fsys.Mkdir(vault.RootDirID, "sub")
		names := []string{"short-a", long1, "short-b", long2, "short-c"}
		for _, kind := range []string{"file", "dir", "link"} {
			first := kind + "-" + names[0]
			switch kind {
			case "file":
				writeFile(t, fsys, vault.RootDirID, first, []byte("payload"))
			case "dir":
				_, id, _ := fsys.Mkdir(vault.RootDirID, first)
				writeFile(t, fsys, id, "child", []byte("child data"))
			case "link":
				fsys.Symlink(vault.RootDirID, first, "target")
			}
			cur, curDir := first, vault.RootDirID
			for i, n := range names[1:] {
				next := kind + "-" + n
				nextDir := []string{sub, vault.RootDirID}[i%2]
				if _, err := fsys.Rename(curDir, cur, nextDir, next, false); err != nil {
					t.Fatalf("%s: rename %q -> %q: %v", kind, cur, next, err)
				}
				if _, err := fsys.Lookup(curDir, cur); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("%s: old name %q still there: %v", kind, cur, err)
				}
				cur, curDir = next, nextDir
				prefix := ""
				if curDir == sub {
					prefix = "sub/"
				}
				switch kind {
				case "file":
					if got := readAll(t, fsys, prefix+cur); string(got) != "payload" {
						t.Fatalf("file after rename: %q", got)
					}
				case "dir":
					if got := readAll(t, fsys, prefix+cur+"/child"); string(got) != "child data" {
						t.Fatalf("dir child after rename: %q", got)
					}
				case "link":
					e, _, _ := fsys.Resolve(prefix + cur)
					if tg, _ := fsys.Readlink(e); tg != "target" {
						t.Fatalf("link after rename: %q", tg)
					}
				}
			}
		}
		// Nothing but the expected entries is left anywhere (no orphaned
		// .c9s folders or name.c9s files).
		want := []string{"dir-short-c", "file-short-c", "link-short-c", "sub"}
		if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, want) {
			t.Fatalf("root = %q", got)
		}
		raw, _ := os.ReadDir(fsys.v.DataPath(vault.RootDirID))
		if len(raw) != len(want)+1 { // + dirid.c9r
			t.Fatalf("root data dir has %d entries, want %d", len(raw), len(want)+1)
		}
		if got := listNames(t, fsys, sub); len(got) != 0 {
			t.Fatalf("sub = %q", got)
		}
	})
}

func TestRenameReplace(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "a", []byte("A"))
	writeFile(t, fsys, vault.RootDirID, "b", []byte("B"))
	if _, err := fsys.Rename(vault.RootDirID, "a", vault.RootDirID, "b", true); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("noReplace: %v", err)
	}
	if _, err := fsys.Rename(vault.RootDirID, "a", vault.RootDirID, "b", false); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, fsys, "b"); string(got) != "A" {
		t.Fatalf("b = %q", got)
	}
	_, d1, _ := fsys.Mkdir(vault.RootDirID, "d1")
	fsys.Mkdir(vault.RootDirID, "d2")
	if _, err := fsys.Rename(vault.RootDirID, "b", vault.RootDirID, "d2", false); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("file over dir: %v", err)
	}
	if _, err := fsys.Rename(vault.RootDirID, "d2", vault.RootDirID, "b", false); !errors.Is(err, syscall.ENOTDIR) {
		t.Fatalf("dir over file: %v", err)
	}
	writeFile(t, fsys, d1, "x", nil)
	if _, err := fsys.Rename(vault.RootDirID, "d2", vault.RootDirID, "d1", false); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("dir over non-empty dir: %v", err)
	}
	fsys.Remove(d1, "x")
	if _, err := fsys.Rename(vault.RootDirID, "d2", vault.RootDirID, "d1", false); err != nil {
		t.Fatalf("dir over empty dir: %v", err)
	}
	if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, []string{"b", "d1"}) {
		t.Fatalf("root = %q", got)
	}
}

func TestRenameDirIntoItself(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	_, a, _ := fsys.Mkdir(vault.RootDirID, "a")
	_, b, _ := fsys.Mkdir(a, "b")
	for _, into := range []string{a, b} {
		if _, err := fsys.Rename(vault.RootDirID, "a", into, "a", false); !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("move into own subtree: %v", err)
		}
	}
}

func TestRenameOpenFile(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	_, f, _ := fsys.Create(vault.RootDirID, "before")
	f.WriteAt([]byte("one "), 0)
	if _, err := fsys.Rename(vault.RootDirID, "before", vault.RootDirID, long1, false); err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte("two"), 4)
	e, _, _ := fsys.Resolve(long1)
	if info, _ := fsys.Stat(e); info.Size != 7 {
		t.Fatalf("size after rename while open: %d", info.Size)
	}
	f.Close()
	if got := readAll(t, fsys, long1); string(got) != "one two" {
		t.Fatalf("got %q", got)
	}
}

func TestRemoveOpenFile(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "f", []byte("old"))
	e, _, _ := fsys.Resolve("f")
	old, _ := fsys.Open(e, false)
	defer old.Close()
	if err := fsys.Remove(vault.RootDirID, "f"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, fsys, vault.RootDirID, "f", []byte("new file"))
	if got := readAll(t, fsys, "f"); string(got) != "new file" {
		t.Fatalf("new file shares old state: %q", got)
	}
	buf := make([]byte, 3)
	if n, _ := old.ReadAt(buf, 0); string(buf[:n]) != "old" {
		t.Fatalf("old handle reads %q", buf[:n])
	}
}

func TestSetModTimeAndTruncate(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "f", randomData(3*cs))
	e, _, _ := fsys.Resolve("f")
	when := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := fsys.SetModTime(e, when); err != nil {
		t.Fatal(err)
	}
	if info, _ := fsys.Stat(e); !info.ModTime.Equal(when) {
		t.Fatalf("mtime %v", info.ModTime)
	}
	if err := fsys.Truncate(e, 10); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, fsys, "f"); !bytes.Equal(got, randomData(3 * cs)[:10]) {
		t.Fatal("truncated content wrong")
	}
}

func TestReadOnlyFS(t *testing.T) {
	b := newBuilder(t, vault.CipherComboGCM)
	b.file(vault.RootDirID, "f", []byte("x"))
	fsys := New(b.v, true)
	e, _, _ := fsys.Resolve("f")
	checks := map[string]error{}
	_, _, checks["create"] = fsys.Create(vault.RootDirID, "n")
	_, _, checks["mkdir"] = fsys.Mkdir(vault.RootDirID, "n")
	_, checks["symlink"] = fsys.Symlink(vault.RootDirID, "n", "t")
	checks["remove"] = fsys.Remove(vault.RootDirID, "f")
	_, checks["rename"] = fsys.Rename(vault.RootDirID, "f", vault.RootDirID, "g", false)
	_, checks["open rw"] = fsys.Open(e, true)
	checks["truncate"] = fsys.Truncate(e, 0)
	for op, err := range checks {
		if !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: err = %v", op, err)
		}
	}
	if got := readAll(t, fsys, "f"); string(got) != "x" {
		t.Fatal("read-only FS changed the file")
	}
}

func TestCloseFlushesOpenWrites(t *testing.T) {
	b := newBuilder(t, vault.CipherComboGCM)
	fsys := New(b.v, false)
	_, f, _ := fsys.Create(vault.RootDirID, "f")
	f.WriteAt([]byte("saved on lock"), 0)
	dir := b.v.Dir
	fsys.Close() // force-lock while the file is open
	f.Close()

	v, err := vault.Open(dir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, New(v, true), "f"); string(got) != "saved on lock" {
		t.Fatalf("got %q", got)
	}
}

// TestConcurrentWriters runs writers on disjoint regions of one file through
// separate handles, with readers, stats and renames of other files in
// parallel. Run with -race.
func TestConcurrentWriters(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	_, f0, _ := fsys.Create(vault.RootDirID, "shared")
	f0.Close()
	e, _, _ := fsys.Resolve("shared")
	const writers, region = 6, cs + 1000 // regions straddle chunk boundaries
	errs := make(chan error, writers+2)
	for w := range writers {
		go func() {
			f, err := fsys.Open(e, true)
			if err != nil {
				errs <- err
				return
			}
			defer f.Close()
			buf := bytes.Repeat([]byte{byte('a' + w)}, region)
			for off := 0; off < region; off += 997 {
				end := min(off+997, region)
				if _, err := f.WriteAt(buf[off:end], int64(w*region+off)); err != nil {
					errs <- err
					return
				}
			}
			errs <- f.Flush()
		}()
	}
	go func() { // reader + stat while writing
		for range 200 {
			if _, err := fsys.Stat(e); err != nil {
				errs <- err
				return
			}
		}
		errs <- nil
	}()
	go func() { // unrelated namespace churn
		for i := range 50 {
			name := "churn" + string(rune('a'+i%2))
			if _, err := fsys.Symlink(vault.RootDirID, name, "x"); err != nil {
				errs <- err
				return
			}
			if err := fsys.Remove(vault.RootDirID, name); err != nil {
				errs <- err
				return
			}
		}
		errs <- nil
	}()
	for range writers + 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	got := readAll(t, fsys, "shared")
	if len(got) != writers*region {
		t.Fatalf("size %d, want %d", len(got), writers*region)
	}
	for w := range writers {
		if !bytes.Equal(got[w*region:(w+1)*region], bytes.Repeat([]byte{byte('a' + w)}, region)) {
			t.Fatalf("region %d corrupted", w)
		}
	}
}
