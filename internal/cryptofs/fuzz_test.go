package cryptofs

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

// FuzzTamperedVault damages a vault the way a broken sync, a half-finished
// upload or a hostile server could: files overwritten, cut short, deleted,
// bits flipped, junk added. Then it browses, reads, writes, renames and
// deletes in it. Errors are fine; panics, hangs and silently wrong data are
// not.
func FuzzTamperedVault(f *testing.F) {
	tmpl := f.TempDir()
	if err := vault.Create(tmpl, []byte("pw"), vault.CreateOptions{ScryptCost: 1024}); err != nil {
		f.Fatal(err)
	}
	v, err := vault.Open(tmpl, []byte("pw"))
	if err != nil {
		f.Fatal(err)
	}
	fsys := New(v, false)
	long := strings.Repeat("long name ", 20)
	sub := mustMkdir(f, fsys, vault.RootDirID, "docs")
	mustMkdir(f, fsys, sub, long+"folder")
	for name, n := range map[string]int{"a.txt": 10, "big.bin": 3*vault.CleartextChunkSize + 7, long + ".txt": 100} {
		_, file, err := fsys.Create(vault.RootDirID, name)
		if err != nil {
			f.Fatal(err)
		}
		file.WriteAt(randomData(n), 0)
		file.Close()
	}
	_, file, _ := fsys.Create(sub, "inner.txt")
	file.WriteAt([]byte("inner"), 0)
	file.Close()
	fsys.Symlink(vault.RootDirID, "ln", "docs/inner.txt")
	fsys.Close()

	f.Add([]byte{0, 3}, []byte("garbage"), "x (1)")
	f.Add([]byte{1, 5, 2, 9}, []byte{}, "")
	f.Add([]byte{3, 0, 4, 1}, []byte("0123456789abcdef0123456789abcdef0123"), "zz.c9r")
	f.Add([]byte{6, 2, 6, 7, 6, 11}, []byte{1, 2, 3}, "y.c9s")

	f.Fuzz(func(t *testing.T, ops, data []byte, name string) {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(tmpl)); err != nil {
			t.Fatal(err)
		}
		tamper(t, dir, ops, data, name)

		v, err := vault.Open(dir, []byte("pw"))
		if err != nil {
			return // the config or masterkey was damaged
		}
		fsys := New(v, false)
		defer fsys.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			explore(t, fsys)
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("hung")
		}
	})
}

func mustMkdir(f *testing.F, fsys *FS, parent, name string) string {
	_, id, err := fsys.Mkdir(parent, name)
	if err != nil {
		f.Fatal(err)
	}
	return id
}

// tamper applies (op, target) byte pairs to the vault's files.
func tamper(t *testing.T, dir string, ops, data []byte, name string) {
	var files, dirs []string
	filepath.WalkDir(filepath.Join(dir, vault.DataDir), func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			if d.IsDir() {
				dirs = append(dirs, p)
			} else {
				files = append(files, p)
			}
		}
		return nil
	})
	files = append(files, filepath.Join(dir, vault.ConfigFile), filepath.Join(dir, vault.MasterkeyFile))
	slices.Sort(files)
	slices.Sort(dirs)
	name = strings.NewReplacer("/", "_", "\x00", "_").Replace(name)
	if name == "" || name == "." || name == ".." {
		name = "junk"
	}
	for i := 0; i+1 < len(ops) && i < 8; i += 2 {
		op, target := ops[i]%8, int(ops[i+1])
		file, folder := files[target%len(files)], dirs[target%len(dirs)]
		switch op {
		case 0: // overwrite
			os.WriteFile(file, data, 0o600)
		case 1: // cut short
			if st, err := os.Stat(file); err == nil && st.Size() > 0 {
				os.Truncate(file, int64(len(data))%st.Size())
			}
		case 2: // lost (e.g. never uploaded)
			os.RemoveAll(file)
		case 3: // junk file
			os.WriteFile(filepath.Join(folder, name), data, 0o600)
		case 4: // junk folder with a dir.c9r
			os.MkdirAll(filepath.Join(folder, name), 0o700)
			os.WriteFile(filepath.Join(folder, name, vault.DirFile), data, 0o600)
		case 5: // appended
			if fh, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0); err == nil {
				fh.Write(data)
				fh.Close()
			}
		case 6: // one bit flipped
			if b, err := os.ReadFile(file); err == nil && len(b) > 0 {
				b[(target*31+len(data))%len(b)] ^= 1 << (target % 8)
				os.WriteFile(file, b, 0o600)
			}
		case 7: // a whole folder lost
			if !strings.HasSuffix(folder, vault.DataDir) {
				os.RemoveAll(folder)
			}
		}
	}
}

// explore walks the vault, reads everything, then makes some changes.
func explore(t *testing.T, fsys *FS) {
	visited := 0
	var walk func(dirID string, depth int)
	walk = func(dirID string, depth int) {
		if depth > 6 || visited > 300 {
			return // a damaged vault can contain loops
		}
		ents, err := fsys.ReadDir(dirID)
		if err != nil {
			return
		}
		for _, e := range ents {
			visited++
			info, err := fsys.Stat(e)
			if err != nil {
				continue
			}
			switch info.Kind {
			case KindDir:
				if id, err := fsys.DirID(e); err == nil {
					walk(id, depth+1)
				}
			case KindSymlink:
				fsys.Readlink(e)
			default:
				readChecked(t, fsys, e, info.Size)
			}
		}
	}
	walk(vault.RootDirID, 0)

	// Changes on top of the damage.
	if e, file, err := fsys.Create(vault.RootDirID, "new file"); err == nil {
		file.WriteAt(randomData(vault.CleartextChunkSize+5), 3)
		file.Close()
		readChecked(t, fsys, e, vault.CleartextChunkSize+8)
	}
	for _, n := range []string{"a.txt", "big.bin", "docs", "ln", strings.Repeat("long name ", 20) + ".txt"} {
		if e, err := fsys.Lookup(vault.RootDirID, n); err == nil {
			if e.Kind == KindFile {
				if file, err := fsys.Open(e, true); err == nil {
					file.WriteAt([]byte("edit"), 5)
					file.Truncate(int64(vault.CleartextChunkSize + 1))
					file.Close()
				}
			}
		}
		fsys.Rename(vault.RootDirID, n, vault.RootDirID, n+" moved", false)
	}
	if _, id, err := fsys.Resolve("docs moved"); err == nil {
		fsys.Rename(vault.RootDirID, "docs moved", id, "into itself", false) // must refuse, not loop
		fsys.Rmdir(vault.RootDirID, "docs moved")
	}
	fsys.Remove(vault.RootDirID, "a.txt moved")
}

// readChecked reads a whole file and checks the bytes match its size.
func readChecked(t *testing.T, fsys *FS, e Entry, size int64) {
	file, err := fsys.Open(e, false)
	if err != nil {
		return
	}
	defer file.Close()
	n, err := io.Copy(io.Discard, io.NewSectionReader(file, 0, size+100))
	if err == nil && n != size && n != file.Size() {
		t.Fatalf("%s: read %d bytes, size says %d", e.Name, n, size)
	}
}

// FuzzListingNames puts one arbitrary file name in a folder and lists it:
// the conflict search must stay fast and never touch what isn't its own.
func FuzzListingNames(f *testing.F) {
	f.Add("abc.c9r")
	f.Add(strings.Repeat("-_", 120) + ".c9r")
	f.Add(strings.Repeat("A", 200) + "==.c9r")
	f.Add("x (1).c9s")
	f.Fuzz(func(t *testing.T, name string) {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") || len(name) > 255 {
			return
		}
		fsys := emptyFS(t, vault.CipherComboGCM)
		p := filepath.Join(fsys.v.DataPath(vault.RootDirID), name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			return // a name this filesystem doesn't allow
		}
		start := time.Now()
		ents, err := fsys.ReadDir(vault.RootDirID)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("listing took %v", d)
		}
		if len(ents) != 0 {
			t.Fatalf("a random name decrypted: %q", ents[0].Name)
		}
		if _, err := os.Lstat(p); err != nil {
			t.Fatal("the foreign file was moved or deleted")
		}
	})
}
