package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Low scrypt cost keeps tests fast; real vaults use 32768.
const testScryptCost = 1024

func newTestVault(t *testing.T, combo string) *Vault {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vault")
	if err := Create(dir, []byte("correct horse"), CreateOptions{CipherCombo: combo, ScryptCost: testScryptCost}); err != nil {
		t.Fatal(err)
	}
	v, err := Open(dir, []byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

func forEachCombo(t *testing.T, f func(t *testing.T, v *Vault)) {
	for _, combo := range []string{CipherComboGCM, CipherComboCTRMAC} {
		t.Run(combo, func(t *testing.T) { f(t, newTestVault(t, combo)) })
	}
}

func TestOpenWrongPassword(t *testing.T) {
	v := newTestVault(t, CipherComboGCM)
	if _, err := Open(v.Dir, []byte("wrong")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("err = %v, want ErrWrongPassword", err)
	}
}

func TestPasswordIsNFCNormalized(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "v")
	composed := []byte("café")    // é as one code point
	decomposed := []byte("café") // e + combining accent
	if err := Create(dir, composed, CreateOptions{ScryptCost: testScryptCost}); err != nil {
		t.Fatal(err)
	}
	v, err := Open(dir, decomposed)
	if err != nil {
		t.Fatalf("decomposed password rejected: %v", err)
	}
	v.Close()
}

func TestNotAVault(t *testing.T) {
	if IsVault(t.TempDir()) {
		t.Fatal("empty dir reported as vault")
	}
	if _, err := Open(t.TempDir(), []byte("x")); !errors.Is(err, ErrNotAVault) {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigTamperDetected(t *testing.T) {
	v := newTestVault(t, CipherComboGCM)
	p := filepath.Join(v.Dir, ConfigFile)
	raw, _ := os.ReadFile(p)
	parts := strings.Split(string(raw), ".")
	// Re-sign nothing; just swap the payload for a different (valid) one.
	parts[1] = b64url.EncodeToString([]byte(`{"format":8,"shorteningThreshold":220,"jti":"x","cipherCombo":"SIV_CTRMAC"}`))
	os.WriteFile(p, []byte(strings.Join(parts, ".")), 0o600)
	if _, err := Open(v.Dir, []byte("correct horse")); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("err = %v, want signature error", err)
	}
}

func TestHubVaultRejected(t *testing.T) {
	tok := &jwt{header: jwtHeader{Kid: "hub+https://hub.example/vaults/1"}}
	if _, err := tok.masterkeyFilename(); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("err = %v", err)
	}
	for _, bad := range []string{"masterkeyfile:../x", "masterkeyfile:", "masterkeyfile:a/b"} {
		tok.header.Kid = bad
		if _, err := tok.masterkeyFilename(); err == nil {
			t.Errorf("kid %q accepted", bad)
		}
	}
}

func TestCreateLayout(t *testing.T) {
	v := newTestVault(t, CipherComboGCM)
	rel := v.Names.HashDirID(RootDirID)
	if !regexp.MustCompile(`^[A-Z2-7]{2}/[A-Z2-7]{30}$`).MatchString(rel) {
		t.Fatalf("HashDirID = %q", rel)
	}
	backup, err := os.ReadFile(filepath.Join(v.DataPath(RootDirID), DirIDBackup))
	if err != nil {
		t.Fatal(err)
	}
	if len(backup) != v.Content.HeaderSize() {
		t.Fatalf("root dirid.c9r has %d bytes, want header only", len(backup))
	}
}

func TestNames(t *testing.T) {
	forEachCombo(t, func(t *testing.T, v *Vault) {
		for _, name := range []string{"a", "hello world.txt", "ünïcödé 🗝", strings.Repeat("long", 60)} {
			enc := v.Names.EncryptName(name, "parent-id")
			if strings.ContainsAny(enc, "+/") {
				t.Fatalf("not base64url: %q", enc)
			}
			got, err := v.Names.DecryptName(enc, "parent-id")
			if err != nil || got != name {
				t.Fatalf("DecryptName = %q, %v", got, err)
			}
			if _, err := v.Names.DecryptName(enc, "other-parent"); err == nil {
				t.Fatal("name decrypted under wrong parent dir")
			}
			if strings.HasSuffix(enc, "=") {
				if got, _ := v.Names.DecryptName(strings.TrimRight(enc, "="), "parent-id"); got != name {
					t.Fatal("unpadded name not accepted")
				}
			}
		}
		if a, b := v.Names.EncryptName("x", "p"), v.Names.EncryptName("x", "p"); a != b {
			t.Fatal("name encryption is not deterministic")
		}
	})
}

func TestShortenName(t *testing.T) {
	got := ShortenName(strings.Repeat("A", 300) + EncryptedExt)
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{27}=\.c9s$`).MatchString(got) {
		t.Fatalf("ShortenName = %q", got)
	}
}

func TestContentRoundTrip(t *testing.T) {
	forEachCombo(t, func(t *testing.T, v *Vault) {
		for _, n := range []int{0, 1, CleartextChunkSize - 1, CleartextChunkSize, CleartextChunkSize + 1, 3*CleartextChunkSize + 77} {
			pt := bytes.Repeat([]byte{0x5a}, n)
			ct, err := v.EncryptContent(pt)
			if err != nil {
				t.Fatal(err)
			}
			if size, err := CleartextSize(v.Content, int64(len(ct))); err != nil || size != int64(n) {
				t.Fatalf("CleartextSize(%d) = %d, %v; want %d", len(ct), size, err, n)
			}
			back, err := v.DecryptContent(ct)
			if err != nil || !bytes.Equal(back, pt) {
				t.Fatalf("len %d: round trip failed: %v", n, err)
			}
		}
	})
}

func TestContentTamper(t *testing.T) {
	forEachCombo(t, func(t *testing.T, v *Vault) {
		ct, _ := v.EncryptContent(bytes.Repeat([]byte("data"), 20000))
		for _, pos := range []int{0, v.Content.HeaderSize() - 1, v.Content.HeaderSize() + 20, len(ct) - 1} {
			bad := bytes.Clone(ct)
			bad[pos] ^= 1
			if _, err := v.DecryptContent(bad); !errors.Is(err, ErrContentAuth) {
				t.Errorf("flip at %d: err = %v", pos, err)
			}
		}
		// Swapping two chunks must fail (chunk number is authenticated).
		hs, cs := v.Content.HeaderSize(), CiphertextChunkSize(v.Content)
		swapped := bytes.Clone(ct)
		copy(swapped[hs:hs+cs], ct[hs+cs:hs+2*cs])
		copy(swapped[hs+cs:hs+2*cs], ct[hs:hs+cs])
		if _, err := v.DecryptContent(swapped); !errors.Is(err, ErrContentAuth) {
			t.Errorf("chunk swap: err = %v", err)
		}
	})
}

func TestCleartextSizeInvalid(t *testing.T) {
	v := newTestVault(t, CipherComboGCM)
	for _, n := range []int64{0, 67, 68 + 1, 68 + 28} {
		if _, err := CleartextSize(v.Content, n); err == nil {
			t.Errorf("CleartextSize(%d) accepted", n)
		}
	}
}

func TestChangePassword(t *testing.T) {
	dir := t.TempDir()
	if err := Create(dir, []byte("old password"), CreateOptions{ScryptCost: testScryptCost}); err != nil {
		t.Fatal(err)
	}
	v, err := Open(dir, []byte("old password"))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := v.EncryptContent([]byte("still readable"))
	v.Close()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, MasterkeyFile))

	if err := ChangePassword(dir, []byte("wrong"), []byte("new password")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong old password: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, MasterkeyFile)); !bytes.Equal(before, after) {
		t.Fatal("masterkey changed after a failed attempt")
	}

	if err := ChangePassword(dir, []byte("old password"), []byte("new password")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, []byte("old password")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password still works: %v", err)
	}
	v, err = Open(dir, []byte("new password"))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if pt, err := v.DecryptContent(ct); err != nil || string(pt) != "still readable" {
		t.Fatalf("content after change: %q, %v", pt, err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), "cryptik-new") {
			t.Errorf("leftover %s", e.Name())
		}
	}
	if err := ChangePassword(t.TempDir(), []byte("a"), []byte("b")); !errors.Is(err, ErrNotAVault) {
		t.Errorf("not a vault: %v", err)
	}
}
