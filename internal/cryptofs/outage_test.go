package cryptofs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"testing"

	"github.com/tneilc/cryptik/internal/vault"
)

// These tests simulate the connection to the storage dropping in the
// middle of a save: after a byte budget, the write in progress is cut short
// and every later read, write, truncate and sync fails, like a dead network
// mount. Then the connection comes back and the vault is opened afresh.
//
// What must hold: no panic, the program saving gets an error (it is never
// told the save worked), and afterwards every 32 KiB chunk of the file
// reads as its old content, its new content, or fails to decrypt: never
// as anything else. At most one chunk (the one being written when the
// connection dropped) is damaged.

var errDown = fmt.Errorf("simulated connection drop: %w", syscall.EIO)

type outage struct {
	mu     sync.Mutex
	budget int64 // bytes that may still be written; -1 = no limit
	down   bool
}

func (o *outage) take(n int) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case o.down:
		return 0, errDown
	case o.budget < 0 || int64(n) <= o.budget:
		if o.budget >= 0 {
			o.budget -= int64(n)
			// Used up exactly: this write got through, then the line dropped.
			o.down = o.budget == 0
		}
		return n, nil
	}
	k := o.budget
	o.budget, o.down = 0, true
	return int(k), errDown
}

func (o *outage) isDown() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.down
}

func (o *outage) restore() {
	o.mu.Lock()
	o.budget, o.down = -1, false
	o.mu.Unlock()
}

type flakyFile struct {
	*os.File
	o *outage
}

func (f *flakyFile) WriteAt(p []byte, off int64) (int, error) {
	k, err := f.o.take(len(p))
	if k > 0 {
		if _, werr := f.File.WriteAt(p[:k], off); werr != nil {
			return 0, werr
		}
	}
	if err != nil {
		return k, err
	}
	return len(p), nil
}

func (f *flakyFile) Write(p []byte) (int, error) {
	k, err := f.o.take(len(p))
	if k > 0 {
		if _, werr := f.File.Write(p[:k]); werr != nil {
			return 0, werr
		}
	}
	if err != nil {
		return k, err
	}
	return len(p), nil
}

func (f *flakyFile) ReadAt(p []byte, off int64) (int, error) {
	if f.o.isDown() {
		return 0, errDown
	}
	return f.File.ReadAt(p, off)
}

func (f *flakyFile) Truncate(size int64) error {
	if f.o.isDown() {
		return errDown
	}
	return f.File.Truncate(size)
}

func (f *flakyFile) Sync() error {
	if f.o.isDown() {
		return errDown
	}
	return f.File.Sync()
}

// withOutage routes ciphertext file I/O through o for the rest of the test.
func withOutage(t *testing.T) *outage {
	o := &outage{budget: -1}
	prev := openCipherFile
	openCipherFile = func(name string, flag int, perm os.FileMode) (cipherFile, error) {
		if o.isDown() {
			return nil, errDown
		}
		f, err := os.OpenFile(name, flag, perm)
		if err != nil {
			return nil, err
		}
		return &flakyFile{f, o}, nil
	}
	t.Cleanup(func() { openCipherFile = prev })
	return o
}

// reopen opens the vault again from disk, as after reconnecting.
func reopen(t *testing.T, fsys *FS) *FS {
	t.Helper()
	v, err := vault.Open(fsys.v.Dir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	re := New(v, false)
	t.Cleanup(func() { re.Close() })
	return re
}

// chunkStates reads every chunk of name and classifies it against the old
// and new contents.
func chunkStates(t *testing.T, fsys *FS, name string, old, new []byte) (damaged int) {
	t.Helper()
	e, err := fsys.Lookup(vault.RootDirID, name)
	if err != nil {
		t.Fatalf("after reconnect, %s is gone: %v", name, err)
	}
	f, err := fsys.Open(e, false)
	if err != nil {
		return 1 // e.g. the header itself was hit: the file reports an error
	}
	defer f.Close()
	n := max(len(old), len(new), int(f.Size()))
	for off := 0; off < n; off += cs {
		buf := make([]byte, cs)
		k, err := f.ReadAt(buf, int64(off))
		if err != nil && !errors.Is(err, io.EOF) {
			damaged++
			continue
		}
		got := buf[:k]
		if !bytes.Equal(got, part(old, off)) && !bytes.Equal(got, part(new, off)) {
			t.Fatalf("chunk at %d reads as neither the old nor the new content (%d bytes)", off, k)
		}
	}
	return damaged
}

func part(b []byte, off int) []byte {
	if off >= len(b) {
		return []byte{}
	}
	return b[off:min(off+cs, len(b))]
}

func TestConnectionDropDuringSave(t *testing.T) {
	for _, combo := range []string{vault.CipherComboGCM, vault.CipherComboCTRMAC} {
		for _, shape := range []struct {
			name           string
			oldLen, newLen int
		}{
			{"overwrite", 5*cs + 100, 5*cs + 100},
			{"grow", 2*cs + 10, 6*cs + 7},
			{"shrink", 6*cs + 7, 2*cs + 10},
		} {
			t.Run(combo+"/"+shape.name, func(t *testing.T) {
				old, new := randomData(shape.oldLen), randomData(shape.newLen)
				// Every byte budget around each chunk boundary, plus a spread.
				full := 0
				{
					fsys := emptyFS(t, combo)
					writeFile(t, fsys, vault.RootDirID, "doc", old)
					o := withOutage(t)
					o.budget = 1 << 40
					save(fsys, "doc", new)
					full = int(1<<40 - o.budget)
				}
				var budgets []int
				for b := 0; b <= full; b += vault.CiphertextChunkSize(emptyFS(t, combo).v.Content) {
					budgets = append(budgets, b-1, b, b+1, b+17)
				}
				for b := 0; b < full; b += full/23 + 1 {
					budgets = append(budgets, b)
				}
				budgets = append(budgets, full-1, full)
				for _, budget := range budgets {
					// At exactly full, every chunk got through and only the
					// final truncate (when shrinking) is left to fail.
					if budget <= 0 || budget > full || (budget == full && shape.newLen >= shape.oldLen) {
						continue
					}
					fsys := emptyFS(t, combo)
					writeFile(t, fsys, vault.RootDirID, "doc", old)
					o := withOutage(t)
					o.budget = int64(budget)
					if err := save(fsys, "doc", new); err == nil {
						t.Fatalf("budget %d of %d: the save reported success", budget, full)
					}
					o.restore()
					re := reopen(t, fsys)
					if d := chunkStates(t, re, "doc", old, new); d > 1 {
						t.Fatalf("budget %d: %d chunks damaged, want at most 1", budget, d)
					}
				}
			})
		}
	}
}

// save writes data as the new content of name and closes it, as an editor
// saving in place does.
func save(fsys *FS, name string, data []byte) error {
	e, err := fsys.Lookup(vault.RootDirID, name)
	if err != nil {
		return err
	}
	f, err := fsys.Open(e, true)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(data, 0); err != nil {
		f.Close()
		return err
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func TestRetryAfterReconnect(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	old, new := randomData(4*cs+3), randomData(4*cs+3)
	writeFile(t, fsys, vault.RootDirID, "doc", old)
	o := withOutage(t)
	e, _ := fsys.Lookup(vault.RootDirID, "doc")
	f, err := fsys.Open(e, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(new, 0); err != nil {
		t.Fatal(err)
	}
	o.budget = int64(cs + 100) // drops during the save
	if err := f.Sync(); err == nil {
		t.Fatal("sync reported success during the outage")
	}
	if err := f.Sync(); err == nil {
		t.Fatal("sync reported success while still down")
	}
	o.restore() // back online: the program saves again
	if err := f.Sync(); err != nil {
		t.Fatalf("sync after reconnect: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, reopen(t, fsys), "doc"); !bytes.Equal(got, new) {
		t.Fatal("content after a retried save is wrong")
	}
}

func TestReadDuringOutage(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboCTRMAC)
	data := randomData(3*cs + 9)
	writeFile(t, fsys, vault.RootDirID, "doc", data)
	o := withOutage(t)
	e, _ := fsys.Lookup(vault.RootDirID, "doc")
	f, err := fsys.Open(e, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, cs)
	f.ReadAt(buf, 0) // warm the cache with chunk 0
	o.budget, o.down = 0, true
	if _, err := f.ReadAt(buf, int64(cs)); err == nil {
		t.Fatal("read succeeded while down")
	}
	o.restore()
	got := make([]byte, len(data))
	if _, err := f.ReadAt(got, 0); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read after reconnect: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("wrong data after reconnect")
	}
}

func TestCreateDuringOutage(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	o := withOutage(t)
	o.budget = 10 // dies while writing the 68-byte header
	if _, _, err := fsys.Create(vault.RootDirID, "new.txt"); err == nil {
		t.Fatal("create reported success")
	}
	o.restore()
	re := reopen(t, fsys)
	if got := listNames(t, re, vault.RootDirID); len(got) != 0 {
		t.Fatalf("a half-created file is listed: %q", got)
	}
	// And it can be created once the connection is back.
	writeFile(t, re, vault.RootDirID, "new.txt", []byte("ok"))
}
