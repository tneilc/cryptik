package vault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func fuzzVaults(f *testing.F) []*Vault {
	var out []*Vault
	for _, combo := range []string{CipherComboGCM, CipherComboCTRMAC} {
		dir := filepath.Join(f.TempDir(), combo)
		if err := Create(dir, []byte("pw"), CreateOptions{CipherCombo: combo, ScryptCost: testScryptCost}); err != nil {
			f.Fatal(err)
		}
		v, err := Open(dir, []byte("pw"))
		if err != nil {
			f.Fatal(err)
		}
		f.Cleanup(v.Close)
		out = append(out, v)
	}
	return out
}

func FuzzNames(f *testing.F) {
	vs := fuzzVaults(f)
	f.Add("notes.txt", "", "")
	f.Add("Ünïcödé 🔐", "some-dir-id", "AAAA====")
	f.Add("a/b", "", "not base64!")
	f.Fuzz(func(t *testing.T, name, dirID, enc string) {
		for _, v := range vs {
			v.Names.DecryptName(enc, dirID) // must not panic
			v.Names.DecryptName(enc+"=", dirID)
			if !utf8.ValidString(name) || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
				continue
			}
			got, err := v.Names.DecryptName(v.Names.EncryptName(name, dirID), dirID)
			if err != nil || got != norm.NFC.String(name) {
				t.Fatalf("round trip %q: %q, %v", name, got, err)
			}
			if _, err := v.Names.DecryptName(v.Names.EncryptName(name, dirID), dirID+"x"); err == nil {
				t.Fatal("name decrypted in the wrong directory")
			}
		}
	})
}

func FuzzContent(f *testing.F) {
	vs := fuzzVaults(f)
	for _, v := range vs {
		ct, _ := v.EncryptContent([]byte("hello"))
		f.Add(ct, []byte("x"))
		f.Add(ct[:len(ct)-1], []byte{})
	}
	f.Add([]byte{}, bytes.Repeat([]byte{1}, CleartextChunkSize+1))
	f.Fuzz(func(t *testing.T, ct, pt []byte) {
		for _, v := range vs {
			v.DecryptContent(ct) // random: must not panic
			for _, size := range []int64{int64(len(ct)), -int64(len(ct)), int64(len(ct)) << 30} {
				CleartextSize(v.Content, size)
			}
			v.Content.DecryptHeader(ct)
			if h, err := v.Content.NewHeader(); err == nil {
				v.Content.DecryptChunk(h, uint64(len(ct)), ct)
			}

			enc, err := v.EncryptContent(pt)
			if err != nil {
				t.Fatal(err)
			}
			got, err := v.DecryptContent(enc)
			if err != nil || !bytes.Equal(got, pt) {
				t.Fatalf("round trip of %d bytes: %v", len(pt), err)
			}
			if n, err := CleartextSize(v.Content, int64(len(enc))); err != nil || n != int64(len(pt)) {
				t.Fatalf("CleartextSize(%d) = %d, %v; want %d", len(enc), n, err, len(pt))
			}
			if len(enc) > 0 && len(ct) > 0 {
				bad := append([]byte(nil), enc...)
				bad[int(ct[0])*7%len(bad)] ^= 0x40
				if got, err := v.DecryptContent(bad); err == nil && !bytes.Equal(got, pt) {
					t.Fatal("tampered content decrypted to something else")
				}
			}
		}
	})
}

func FuzzVaultConfig(f *testing.F) {
	vs := fuzzVaults(f)
	raw, _ := os.ReadFile(filepath.Join(vs[0].Dir, ConfigFile))
	f.Add(string(raw))
	f.Add("a.b.c")
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Fuzz(func(t *testing.T, token string) {
		tok, err := parseJWT(token)
		if err != nil {
			return
		}
		tok.masterkeyFilename()
		key := bytes.Repeat([]byte{3}, 64)
		if tok.verify(key) == nil {
			t.Fatal("a token not signed with this key verified")
		}
	})
}

func FuzzMasterkeyFile(f *testing.F) {
	dir := f.TempDir()
	if err := Create(dir, []byte("pw"), CreateOptions{ScryptCost: testScryptCost}); err != nil {
		f.Fatal(err)
	}
	good, _ := os.ReadFile(filepath.Join(dir, MasterkeyFile))
	f.Add(good, []byte("pw"))
	f.Add([]byte(`{"version":999,"scryptCostParam":1048576,"scryptBlockSize":64}`), []byte("pw"))
	f.Add([]byte(`{}`), []byte{})
	f.Fuzz(func(t *testing.T, data, pw []byte) {
		// Keep each run fast: real scrypt costs are tested elsewhere; here we
		// check the parser and the limits.
		var probe struct {
			N int `json:"scryptCostParam"`
			R int `json:"scryptBlockSize"`
		}
		if json.Unmarshal(data, &probe) == nil && int64(probe.N)*int64(probe.R) > 1<<14 {
			if k, err := loadMasterkey(data, pw); err == nil {
				k.Destroy()
				if 128*int64(probe.N)*int64(probe.R) > maxScryptMemory {
					t.Fatal("accepted scrypt parameters over the memory limit")
				}
			}
			return
		}
		if k, err := loadMasterkey(data, pw); err == nil {
			k.Destroy()
		}
	})
}
