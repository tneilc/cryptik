package primitive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

// ErrSIVAuth is returned when an AES-SIV ciphertext fails authentication.
var ErrSIVAuth = errors.New("aes-siv: authentication failed")

// SIV is deterministic authenticated encryption per RFC 5297.
//
// Cryptomator calls its two keys (encKey, macKey) and passes them as
// (ctrKey, macKey); in RFC 5297 terms the combined key is macKey||ctrKey.
type SIV struct {
	mac cipher.Block
	ctr cipher.Block
}

// NewSIV creates an AES-SIV instance from separate CTR and MAC keys
// (16, 24 or 32 bytes each).
func NewSIV(ctrKey, macKey []byte) (*SIV, error) {
	m, err := aes.NewCipher(macKey)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(ctrKey)
	if err != nil {
		return nil, err
	}
	return &SIV{mac: m, ctr: c}, nil
}

// s2v implements the S2V construction over the associated data followed by
// the plaintext as the final component.
func (s *SIV) s2v(plaintext []byte, ad [][]byte) [blockSize]byte {
	var zero [blockSize]byte
	d := cmac(s.mac, zero[:])
	for _, a := range ad {
		m := cmac(s.mac, a)
		d = dbl(d)
		subtle.XORBytes(d[:], d[:], m[:])
	}
	var t []byte
	if len(plaintext) >= blockSize {
		t = make([]byte, len(plaintext))
		copy(t, plaintext)
		off := len(t) - blockSize
		subtle.XORBytes(t[off:], t[off:], d[:])
	} else {
		d = dbl(d)
		var padded [blockSize]byte
		copy(padded[:], plaintext)
		padded[len(plaintext)] = 0x80
		subtle.XORBytes(d[:], d[:], padded[:])
		t = d[:]
	}
	return cmac(s.mac, t)
}

func (s *SIV) ctrXOR(dst, src []byte, v [blockSize]byte) {
	q := v
	q[8] &= 0x7f
	q[12] &= 0x7f
	cipher.NewCTR(s.ctr, q[:]).XORKeyStream(dst, src)
}

// Seal returns V || C for the given plaintext and associated data.
func (s *SIV) Seal(plaintext []byte, ad ...[]byte) []byte {
	v := s.s2v(plaintext, ad)
	out := make([]byte, blockSize+len(plaintext))
	copy(out, v[:])
	s.ctrXOR(out[blockSize:], plaintext, v)
	return out
}

// Open authenticates and decrypts a V || C ciphertext.
func (s *SIV) Open(ciphertext []byte, ad ...[]byte) ([]byte, error) {
	if len(ciphertext) < blockSize {
		return nil, ErrSIVAuth
	}
	var v [blockSize]byte
	copy(v[:], ciphertext[:blockSize])
	pt := make([]byte, len(ciphertext)-blockSize)
	s.ctrXOR(pt, ciphertext[blockSize:], v)
	check := s.s2v(pt, ad)
	if subtle.ConstantTimeCompare(check[:], v[:]) != 1 {
		clear(pt)
		return nil, ErrSIVAuth
	}
	return pt, nil
}
