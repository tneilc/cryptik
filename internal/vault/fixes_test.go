package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestVersionMacTamperDetected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	if err := Create(dir, []byte("pw"), CreateOptions{ScryptCost: testScryptCost}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, MasterkeyFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var f masterkeyFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f.VersionMac[0] ^= 1
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, []byte("pw")); err == nil || !strings.Contains(err.Error(), "version MAC") {
		t.Fatalf("Open with bad versionMac: %v", err)
	}
}

func TestChangePasswordConcurrent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	if err := Create(dir, []byte("old password"), CreateOptions{ScryptCost: testScryptCost}); err != nil {
		t.Fatal(err)
	}
	pws := [][]byte{[]byte("new password one"), []byte("new password two")}
	var wg sync.WaitGroup
	errs := make([]error, len(pws))
	for i := range pws {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = ChangePassword(dir, []byte("old password"), pws[i])
		}(i)
	}
	wg.Wait()
	ok := 0
	var winner []byte
	for i, err := range errs {
		if err == nil {
			ok++
			winner = pws[i]
		}
	}
	if ok != 1 {
		t.Fatalf("successful password changes = %d, want 1 (errs: %v)", ok, errs)
	}
	v, err := Open(dir, winner)
	if err != nil {
		t.Fatalf("vault does not open with the winning password: %v", err)
	}
	v.Close()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".cryptik-new-") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestWriteNewExclusiveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := writeNewExclusive(link, []byte("clobber"), 0o600); err == nil {
		t.Fatal("writeNewExclusive followed/overwrote a symlink")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep me" {
		t.Fatalf("symlink target = %q", got)
	}
}
