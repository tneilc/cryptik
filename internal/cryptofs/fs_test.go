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
	"testing"

	"github.com/tneilc/cryptik/internal/vault"
)

// builder writes a vault the way Cryptomator lays it out on disk.
type builder struct {
	t *testing.T
	v *vault.Vault
}

func newBuilder(t *testing.T, combo string) *builder {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vault")
	if err := vault.Create(dir, []byte("pw"), vault.CreateOptions{CipherCombo: combo, ScryptCost: 1024}); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(dir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return &builder{t: t, v: v}
}

// node returns the ciphertext node path and whether it is shortened.
func (b *builder) node(parentID, name string) (string, bool) {
	enc := b.v.Names.EncryptName(name, parentID) + vault.EncryptedExt
	if len(enc) > b.v.Config.ShorteningThreshold {
		n := filepath.Join(b.v.DataPath(parentID), vault.ShortenName(enc))
		b.must(os.MkdirAll(n, 0o700))
		b.must(os.WriteFile(filepath.Join(n, vault.LongNameFile), []byte(enc), 0o600))
		return n, true
	}
	return filepath.Join(b.v.DataPath(parentID), enc), false
}

func (b *builder) must(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *builder) encrypt(data []byte) []byte {
	ct, err := b.v.EncryptContent(data)
	b.must(err)
	return ct
}

func (b *builder) file(parentID, name string, data []byte) {
	n, short := b.node(parentID, name)
	if short {
		n = filepath.Join(n, vault.ContentsFile)
	}
	b.must(os.WriteFile(n, b.encrypt(data), 0o600))
}

func (b *builder) mkdir(parentID, name string) string {
	n, _ := b.node(parentID, name)
	id := vault.NewDirID()
	b.must(os.MkdirAll(n, 0o700))
	b.must(os.WriteFile(filepath.Join(n, vault.DirFile), []byte(id), 0o600))
	data := b.v.DataPath(id)
	b.must(os.MkdirAll(data, 0o700))
	b.must(os.WriteFile(filepath.Join(data, vault.DirIDBackup), b.encrypt([]byte(id)), 0o600))
	return id
}

func (b *builder) symlink(parentID, name, target string) {
	n, _ := b.node(parentID, name)
	b.must(os.MkdirAll(n, 0o700))
	b.must(os.WriteFile(filepath.Join(n, vault.SymlinkFile), b.encrypt([]byte(target)), 0o600))
}

func randomData(n int) []byte {
	r := rand.New(rand.NewPCG(1, uint64(n)))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

var longName = strings.Repeat("very long file name ", 12) + ".txt"

// fixture builds:
//
//	/hello.txt          "hello world"
//	/empty
//	/big.bin            3.5 chunks of random data
//	/docs/              (dir)
//	/docs/<longName>    "long"
//	/docs/sub/          (dir)
//	/docs/sub/deep.txt  "deep"
//	/<longName>.d/      (dir with a shortened name)
//	/link -> docs/sub/deep.txt
func fixture(t *testing.T, combo string) (*FS, []byte) {
	b := newBuilder(t, combo)
	root := vault.RootDirID
	big := randomData(3*vault.CleartextChunkSize + vault.CleartextChunkSize/2)
	b.file(root, "hello.txt", []byte("hello world"))
	b.file(root, "empty", nil)
	b.file(root, "big.bin", big)
	docs := b.mkdir(root, "docs")
	b.file(docs, longName, []byte("long"))
	sub := b.mkdir(docs, "sub")
	b.file(sub, "deep.txt", []byte("deep"))
	b.mkdir(root, longName+".d")
	b.symlink(root, "link", "docs/sub/deep.txt")

	// Noise a real synced vault contains: a sync-client conflict copy (shown
	// as "hello (1).txt", see conflict_test.go) and an unrelated file.
	enc := b.v.Names.EncryptName("hello.txt", root)
	b.must(os.WriteFile(filepath.Join(b.v.DataPath(root), enc+" (1).c9r"), b.encrypt([]byte("hello from the other device")), 0o600))
	b.must(os.WriteFile(filepath.Join(b.v.DataPath(root), ".DS_Store"), []byte("x"), 0o600))
	return New(b.v, false), big
}

func forEachCombo(t *testing.T, f func(t *testing.T, fsys *FS, big []byte)) {
	for _, combo := range []string{vault.CipherComboGCM, vault.CipherComboCTRMAC} {
		t.Run(combo, func(t *testing.T) {
			fsys, big := fixture(t, combo)
			f(t, fsys, big)
		})
	}
}

func names(es []Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Name)
	}
	slices.Sort(out)
	return out
}

func TestReadDir(t *testing.T) {
	forEachCombo(t, func(t *testing.T, fsys *FS, _ []byte) {
		root, err := fsys.ReadDir(vault.RootDirID)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"big.bin", "docs", "empty", "hello (1).txt", "hello.txt", "link", longName + ".d"}
		slices.Sort(want)
		if got := names(root); !slices.Equal(got, want) {
			t.Fatalf("root = %q\nwant  %q", got, want)
		}
		for _, e := range root {
			info, err := fsys.Stat(e)
			if err != nil {
				t.Fatalf("Stat(%s): %v", e.Name, err)
			}
			wantKind := map[string]Kind{"docs": KindDir, longName + ".d": KindDir, "link": KindSymlink}[e.Name]
			if info.Kind != wantKind {
				t.Errorf("%s: kind %v, want %v", e.Name, info.Kind, wantKind)
			}
		}
	})
}

func TestResolveAndRead(t *testing.T) {
	forEachCombo(t, func(t *testing.T, fsys *FS, big []byte) {
		cases := map[string]string{
			"hello.txt":          "hello world",
			"/docs/sub/deep.txt": "deep",
			"docs/" + longName:   "long",
			"empty":              "",
			"docs/../hello.txt":  "hello world",
		}
		for p, want := range cases {
			e, _, err := fsys.Resolve(p)
			if err != nil {
				t.Fatalf("Resolve(%q): %v", p, err)
			}
			info, _ := fsys.Stat(e)
			if info.Size != int64(len(want)) {
				t.Errorf("%s: size %d, want %d", p, info.Size, len(want))
			}
			f, err := fsys.Open(e, false)
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(io.NewSectionReader(f, 0, f.Size()))
			f.Close()
			if err != nil || string(got) != want {
				t.Errorf("%s: read %q, %v", p, got, err)
			}
		}

		e, _, err := fsys.Resolve("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		f, err := fsys.Open(e, false)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if f.Size() != int64(len(big)) {
			t.Fatalf("big size %d", f.Size())
		}
		// Random reads crossing chunk boundaries, plus reads past the end.
		r := rand.New(rand.NewPCG(7, 7))
		for range 200 {
			off := r.Int64N(int64(len(big)) + 100)
			buf := make([]byte, r.IntN(3*vault.CleartextChunkSize))
			n, err := f.ReadAt(buf, off)
			end := min(off+int64(len(buf)), int64(len(big)))
			wantN := max(0, int(end-off))
			if n != wantN || !bytes.Equal(buf[:n], big[off:off+int64(n)]) {
				t.Fatalf("ReadAt(len %d, off %d) = %d, %v", len(buf), off, n, err)
			}
			if n < len(buf) && err != io.EOF {
				t.Fatalf("short read without EOF: %v", err)
			}
		}
	})
}

func TestResolveErrors(t *testing.T) {
	fsys, _ := fixture(t, vault.CipherComboGCM)
	if _, _, err := fsys.Resolve("nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, _, err := fsys.Resolve("hello.txt/x"); err == nil {
		t.Error("descended into a file")
	}
	e, id, err := fsys.Resolve("/")
	if err != nil || e.Kind != KindDir || id != vault.RootDirID {
		t.Errorf("root: %v %v %q", e, err, id)
	}
	e, _, _ = fsys.Resolve("docs")
	if _, err := fsys.Open(e, false); err == nil {
		t.Error("opened a directory as a file")
	}
}

func TestSymlink(t *testing.T) {
	forEachCombo(t, func(t *testing.T, fsys *FS, _ []byte) {
		e, _, err := fsys.Resolve("link")
		if err != nil {
			t.Fatal(err)
		}
		if e.Kind != KindSymlink {
			t.Fatalf("kind %v", e.Kind)
		}
		target, err := fsys.Readlink(e)
		if err != nil || target != "docs/sub/deep.txt" {
			t.Fatalf("Readlink = %q, %v", target, err)
		}
	})
}

func TestShortenedDirectory(t *testing.T) {
	fsys, _ := fixture(t, vault.CipherComboGCM)
	e, id, err := fsys.Resolve(longName + ".d")
	if err != nil || e.Kind != KindDir || id == "" {
		t.Fatalf("Resolve = %v, %q, %v", e, id, err)
	}
	if ents, err := fsys.ReadDir(id); err != nil || len(ents) != 0 {
		t.Fatalf("ReadDir = %v, %v", ents, err)
	}
}

func TestCorruptChunk(t *testing.T) {
	fsys, _ := fixture(t, vault.CipherComboGCM)
	e, _, _ := fsys.Resolve("big.bin")
	p := e.contentPath()
	data, _ := os.ReadFile(p)
	off := fsys.v.Content.HeaderSize() + vault.CiphertextChunkSize(fsys.v.Content) + 50
	data[off] ^= 1
	os.WriteFile(p, data, 0o600)

	f, err := fsys.Open(e, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, 10)
	if _, err := f.ReadAt(buf, 0); err != nil {
		t.Fatalf("chunk 0 should still read: %v", err)
	}
	if _, err := f.ReadAt(buf, vault.CleartextChunkSize); !errors.Is(err, vault.ErrContentAuth) {
		t.Fatalf("corrupt chunk 1: err = %v", err)
	}
}

func TestCloseLocksEverything(t *testing.T) {
	fsys, _ := fixture(t, vault.CipherComboGCM)
	e, _, _ := fsys.Resolve("big.bin")
	f, err := fsys.Open(e, false)
	if err != nil {
		t.Fatal(err)
	}
	fsys.Close()
	if _, err := f.ReadAt(make([]byte, 10), 0); !errors.Is(err, ErrLocked) {
		t.Errorf("read after lock: %v", err)
	}
	if _, err := fsys.ReadDir(vault.RootDirID); !errors.Is(err, ErrLocked) {
		t.Errorf("readdir after lock: %v", err)
	}
	if _, _, err := fsys.Resolve("hello.txt"); !errors.Is(err, ErrLocked) {
		t.Errorf("resolve after lock: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("closing a file after lock: %v", err)
	}
	fsys.Close() // idempotent
}

func TestCloseWhileReading(t *testing.T) {
	fsys, big := fixture(t, vault.CipherComboCTRMAC)
	e, _, _ := fsys.Resolve("big.bin")
	done := make(chan struct{})
	for range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			f, err := fsys.Open(e, false)
			if err != nil {
				return // already locked
			}
			defer f.Close()
			buf := make([]byte, 4096)
			for i := 0; ; i++ {
				off := int64(i*4096) % int64(len(big))
				n, err := f.ReadAt(buf, off)
				if errors.Is(err, ErrLocked) {
					return
				}
				if err != nil && err != io.EOF || !bytes.Equal(buf[:n], big[off:off+int64(n)]) {
					t.Errorf("bad read before lock: %v", err)
					return
				}
			}
		}()
	}
	fsys.Close()
	for range 8 {
		<-done
	}
}
