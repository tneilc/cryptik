package primitive

import (
	"bytes"
	"testing"
)

func FuzzSIV(f *testing.F) {
	s, _ := NewSIV(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	f.Add([]byte("hello"), []byte("dir"), []byte{})
	f.Add(s.Seal([]byte("name.txt"), []byte("")), []byte(""), []byte{1})
	f.Fuzz(func(t *testing.T, data, ad, garbage []byte) {
		// Random input must be rejected cleanly...
		if pt, err := s.Open(data, ad); err == nil && !bytes.Equal(s.Seal(pt, ad), data) {
			t.Fatal("Open accepted something Seal wouldn't produce")
		}
		// ...and sealing must round-trip.
		ct := s.Seal(data, ad)
		pt, err := s.Open(ct, ad)
		if err != nil || !bytes.Equal(pt, data) {
			t.Fatalf("round trip: %v", err)
		}
		if len(garbage) > 0 {
			bad := append([]byte(nil), ct...)
			bad[int(garbage[0])%len(bad)] ^= 1 | garbage[len(garbage)-1]
			if _, err := s.Open(bad, ad); err == nil {
				t.Fatal("tampered ciphertext accepted")
			}
		}
	})
}

func FuzzKeyUnwrap(f *testing.F) {
	kek := bytes.Repeat([]byte{7}, 32)
	w, _ := KeyWrap(kek, bytes.Repeat([]byte{9}, 32))
	f.Add(w)
	f.Add([]byte{})
	f.Add(make([]byte, 7))
	f.Fuzz(func(t *testing.T, wrapped []byte) {
		if key, err := KeyUnwrap(kek, wrapped); err == nil {
			again, err := KeyWrap(kek, key)
			if err != nil || !bytes.Equal(again, wrapped) {
				t.Fatal("unwrap accepted a non-canonical input")
			}
		}
	})
}
