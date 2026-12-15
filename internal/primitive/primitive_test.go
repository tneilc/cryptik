package primitive

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 4493 section 4 test vectors.
func TestCMAC(t *testing.T) {
	key := unhex(t, "2b7e1516 28aed2a6 abf71588 09cf4f3c")
	c, _ := aes.NewCipher(key)
	cases := []struct{ msg, mac string }{
		{"", "bb1d6929 e9593728 7fa37d12 9b756746"},
		{"6bc1bee2 2e409f96 e93d7e11 7393172a", "070a16b4 6b4d4144 f79bdd9d d04a287c"},
		{"6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac 45af8e51 30c81c46 a35ce411",
			"dfa66747 de9ae630 30ca3261 1497c827"},
	}
	for _, tc := range cases {
		got := cmac(c, unhex(t, tc.msg))
		if !bytes.Equal(got[:], unhex(t, tc.mac)) {
			t.Errorf("cmac(%q) = %x", tc.msg, got)
		}
	}
}

// RFC 5297 appendix A.1 (deterministic authenticated encryption).
func TestSIV(t *testing.T) {
	key := unhex(t, "fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff")
	ad := unhex(t, "10111213 14151617 18191a1b 1c1d1e1f 20212223 24252627")
	pt := unhex(t, "11223344 55667788 99aabbcc ddee")
	want := unhex(t, "85632d07 c6e8f37f 950acd32 0a2ecc93 40c02b96 90c4dc04 daef7f6a fe5c")

	// RFC key = K1 (MAC) || K2 (CTR).
	s, err := NewSIV(key[16:], key[:16])
	if err != nil {
		t.Fatal(err)
	}
	got := s.Seal(pt, ad)
	if !bytes.Equal(got, want) {
		t.Fatalf("Seal = %x\nwant  %x", got, want)
	}
	back, err := s.Open(got, ad)
	if err != nil || !bytes.Equal(back, pt) {
		t.Fatalf("Open = %x, %v", back, err)
	}
	got[len(got)-1] ^= 1
	if _, err := s.Open(got, ad); err != ErrSIVAuth {
		t.Fatalf("tampered Open err = %v", err)
	}
	if _, err := s.Open(want, []byte("other ad")); err != ErrSIVAuth {
		t.Fatalf("wrong-AD Open err = %v", err)
	}
}

func TestSIVEmptyAndLong(t *testing.T) {
	s, _ := NewSIV(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	for _, n := range []int{0, 1, 15, 16, 17, 100} {
		pt := bytes.Repeat([]byte{'x'}, n)
		ct := s.Seal(pt)
		back, err := s.Open(ct)
		if err != nil || !bytes.Equal(back, pt) {
			t.Fatalf("len %d round trip failed: %v", n, err)
		}
	}
}

// RFC 3394 section 4.6: 256-bit key data with a 256-bit KEK.
func TestKeyWrap(t *testing.T) {
	kek := unhex(t, "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	key := unhex(t, "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
	want := unhex(t, "28C9F404C4B810F4 CBCCB35CFB87F826 3F5786E2D80ED326 CBC7F0E71A99F43B FB988B9B7A02DD21")

	got, err := KeyWrap(kek, key)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("KeyWrap = %x, %v", got, err)
	}
	back, err := KeyUnwrap(kek, got)
	if err != nil || !bytes.Equal(back, key) {
		t.Fatalf("KeyUnwrap = %x, %v", back, err)
	}
	kek[0] ^= 1
	if _, err := KeyUnwrap(kek, got); err != ErrKeyUnwrap {
		t.Fatalf("wrong KEK err = %v", err)
	}
}
