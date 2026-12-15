package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tneilc/cryptik/internal/vault"
)

// withStdio feeds stdin and captures stdout while f runs.
func withStdio(t *testing.T, stdin string, f func() error) (string, error) {
	t.Helper()
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	inW.WriteString(stdin)
	inW.Close()
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	err := f()
	os.Stdin, os.Stdout = oldIn, oldOut
	outW.Close()
	var buf bytes.Buffer
	io.Copy(&buf, outR)
	return buf.String(), err
}

func TestCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "My Vault")
	if err := vault.Create(dir, []byte("s3cret"), vault.CreateOptions{ScryptCost: 1024}); err != nil {
		t.Fatal(err)
	}
	v, _ := vault.Open(dir, []byte("s3cret"))
	ct, _ := v.EncryptContent([]byte("top secret notes\n"))
	name := v.Names.EncryptName("notes.txt", vault.RootDirID) + vault.EncryptedExt
	os.WriteFile(filepath.Join(v.DataPath(vault.RootDirID), name), ct, 0o600)
	v.Close()

	out, err := withStdio(t, "s3cret\n", func() error { return cmdLs([]string{dir}) })
	if err != nil || !strings.Contains(out, "notes.txt") || !strings.Contains(out, " 17 ") {
		t.Fatalf("ls: %q, %v", out, err)
	}
	out, err = withStdio(t, "s3cret\n", func() error { return cmdCat([]string{dir, "notes.txt"}) })
	if err != nil || out != "top secret notes\n" {
		t.Fatalf("cat: %q, %v", out, err)
	}
	_, err = withStdio(t, "nope\n", func() error { return cmdLs([]string{dir}) })
	if !errors.Is(err, vault.ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
}
