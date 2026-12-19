package cryptofs

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tneilc/cryptik/internal/vault"
)

func TestZeroLengthWritePastEOF(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	_, f, err := fsys.Create(vault.RootDirID, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if n, err := f.WriteAt(nil, 100); n != 0 || err != nil {
		t.Fatalf("zero-length write = %d, %v", n, err)
	}
	if f.Size() != 0 {
		t.Fatalf("zero-length write past EOF grew file to %d", f.Size())
	}
}

func TestOpenFileStatAfterRemove(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "f", []byte("data"))
	e, _, _ := fsys.Resolve("f")
	f, err := fsys.Open(e, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := fsys.Remove(vault.RootDirID, "f"); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat on unlinked open file: %v", err)
	}
	if info.Size != 4 || info.Kind != KindFile {
		t.Fatalf("Stat = %+v", info)
	}
	when := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := f.SetModTime(when); err != nil {
		t.Fatalf("SetModTime on unlinked open file: %v", err)
	}
	info, err = f.Stat()
	if err != nil || !info.ModTime.Equal(when) {
		t.Fatalf("modtime after SetModTime = %v, %v; want %v", info.ModTime, err, when)
	}
	buf := make([]byte, 4)
	if n, err := f.ReadAt(buf, 0); err != nil || string(buf[:n]) != "data" {
		t.Fatalf("old handle read %q, %v", buf[:n], err)
	}
}

func TestOpenFileStatAfterRenameOver(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "src", []byte("new content"))
	writeFile(t, fsys, vault.RootDirID, "dst", []byte("old"))
	eDst, _, _ := fsys.Resolve("dst")
	old, err := fsys.Open(eDst, false)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := fsys.Rename(vault.RootDirID, "src", vault.RootDirID, "dst", false); err != nil {
		t.Fatal(err)
	}
	info, err := old.Stat()
	if err != nil {
		t.Fatalf("Stat on overwritten open file: %v", err)
	}
	if info.Size != 3 {
		t.Fatalf("old handle size = %d, want 3", info.Size)
	}
	got, _ := io.ReadAll(io.NewSectionReader(old, 0, old.Size()))
	if string(got) != "old" {
		t.Fatalf("old handle reads %q", got)
	}
	if got := readAll(t, fsys, "dst"); string(got) != "new content" {
		t.Fatalf("dst = %q", got)
	}
}

func TestAlternativeNamesByteLimit(t *testing.T) {
	name := strings.Repeat("漢", 83) + ".txt"
	if len(name) > maxNameBytes {
		t.Fatal("fixture name too long")
	}
	suffix := " (1)"
	if len(name)+len(suffix) <= maxNameBytes {
		t.Fatal("fixture does not exceed NAME_MAX with suffix")
	}
	for _, alt := range alternativeNames(name, suffix, 220) {
		if len(alt) > maxNameBytes {
			t.Errorf("%q is %d bytes, want <= %d", alt, len(alt), maxNameBytes)
		}
		if err := validName(alt); err != nil {
			t.Errorf("validName(%q) = %v", alt, err)
		}
		if strings.ContainsRune(alt, '\uFFFD') {
			t.Errorf("broken UTF-8 in %q", alt)
		}
	}
}

func TestRenameReplacesWithoutLeavingHiddenFiles(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	writeFile(t, fsys, vault.RootDirID, "a", []byte("A"))
	writeFile(t, fsys, vault.RootDirID, "b", []byte("B"))
	if _, err := fsys.Rename(vault.RootDirID, "a", vault.RootDirID, "b", false); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, fsys, "b"); !bytes.Equal(got, []byte("A")) {
		t.Fatalf("b = %q", got)
	}
	raw, err := os.ReadDir(fsys.v.DataPath(vault.RootDirID))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range raw {
		if strings.HasPrefix(e.Name(), ".cryptik-") {
			t.Errorf("leftover hidden file %q", e.Name())
		}
	}
	if err := fsys.Remove(vault.RootDirID, "b"); err != nil {
		t.Fatal(err)
	}
}
