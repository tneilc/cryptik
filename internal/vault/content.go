package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// CleartextChunkSize is the plaintext size of every chunk but the last.
const CleartextChunkSize = 32 * 1024

// ErrContentAuth means a file header or chunk failed authentication: the file
// is corrupt, truncated, or was modified outside Cryptomator.
var ErrContentAuth = errors.New("file content authentication failed")

var reservedHeaderBytes = [8]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

// FileHeader is the decrypted per-file header.
type FileHeader struct {
	Nonce      []byte
	ContentKey []byte
}

// Destroy zeroes the content key.
func (h *FileHeader) Destroy() { clear(h.ContentKey) }

// ContentCryptor encrypts and decrypts file contents for one cipher combo.
type ContentCryptor interface {
	HeaderSize() int
	// ChunkOverhead is ciphertext chunk size minus cleartext chunk size.
	ChunkOverhead() int
	DecryptHeader(ciphertext []byte) (*FileHeader, error)
	EncryptHeader(h *FileHeader) ([]byte, error)
	NewHeader() (*FileHeader, error)
	DecryptChunk(h *FileHeader, chunk uint64, ciphertext []byte) ([]byte, error)
	EncryptChunk(h *FileHeader, chunk uint64, plaintext []byte) ([]byte, error)
}

// CiphertextChunkSize is the on-disk size of a full chunk.
func CiphertextChunkSize(c ContentCryptor) int { return CleartextChunkSize + c.ChunkOverhead() }

// CleartextSize converts an encrypted file's size to its plaintext size.
func CleartextSize(c ContentCryptor, ciphertextSize int64) (int64, error) {
	payload := ciphertextSize - int64(c.HeaderSize())
	if payload < 0 {
		return 0, ErrContentAuth
	}
	full := int64(CiphertextChunkSize(c))
	n, rem := payload/full, payload%full
	size := n * CleartextChunkSize
	if rem > 0 {
		if rem <= int64(c.ChunkOverhead()) {
			return 0, ErrContentAuth
		}
		size += rem - int64(c.ChunkOverhead())
	}
	return size, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

func newHeader(nonceLen int) (*FileHeader, error) {
	nonce, err := randomBytes(nonceLen)
	if err != nil {
		return nil, err
	}
	key, err := randomBytes(keyLen)
	if err != nil {
		return nil, err
	}
	return &FileHeader{Nonce: nonce, ContentKey: key}, nil
}

func headerPayload(h *FileHeader) []byte {
	p := make([]byte, 0, len(reservedHeaderBytes)+keyLen)
	p = append(p, reservedHeaderBytes[:]...)
	return append(p, h.ContentKey...)
}

// --- SIV_GCM -------------------------------------------------------------
//
// header: nonce(12) | AES-GCM(encKey, payload(40)) incl. tag(16)  = 68 bytes
// chunk:  nonce(12) | AES-GCM(contentKey, data, aad=chunkNo(8,BE)|headerNonce) | tag(16)

type gcmCryptor struct {
	headerAEAD cipher.AEAD
}

const gcmNonceLen = 12

func newGCMCryptor(k *Masterkey) (*gcmCryptor, error) {
	a, err := newGCM(k.enc)
	if err != nil {
		return nil, err
	}
	return &gcmCryptor{headerAEAD: a}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (g *gcmCryptor) HeaderSize() int    { return gcmNonceLen + 40 + 16 }
func (g *gcmCryptor) ChunkOverhead() int { return gcmNonceLen + 16 }

func (g *gcmCryptor) NewHeader() (*FileHeader, error) { return newHeader(gcmNonceLen) }

func (g *gcmCryptor) DecryptHeader(ct []byte) (*FileHeader, error) {
	if len(ct) != g.HeaderSize() {
		return nil, ErrContentAuth
	}
	nonce := ct[:gcmNonceLen]
	pt, err := g.headerAEAD.Open(nil, nonce, ct[gcmNonceLen:], nil)
	if err != nil {
		return nil, ErrContentAuth
	}
	key := append([]byte(nil), pt[8:]...)
	clear(pt)
	return &FileHeader{Nonce: append([]byte(nil), nonce...), ContentKey: key}, nil
}

func (g *gcmCryptor) EncryptHeader(h *FileHeader) ([]byte, error) {
	p := headerPayload(h)
	defer clear(p)
	out := append([]byte(nil), h.Nonce...)
	return g.headerAEAD.Seal(out, h.Nonce, p, nil), nil
}

func chunkAAD(chunk uint64, headerNonce []byte) []byte {
	aad := make([]byte, 8, 8+len(headerNonce))
	binary.BigEndian.PutUint64(aad, chunk)
	return append(aad, headerNonce...)
}

func (g *gcmCryptor) DecryptChunk(h *FileHeader, chunk uint64, ct []byte) ([]byte, error) {
	if len(ct) < g.ChunkOverhead() {
		return nil, ErrContentAuth
	}
	a, err := newGCM(h.ContentKey)
	if err != nil {
		return nil, err
	}
	pt, err := a.Open(nil, ct[:gcmNonceLen], ct[gcmNonceLen:], chunkAAD(chunk, h.Nonce))
	if err != nil {
		return nil, ErrContentAuth
	}
	return pt, nil
}

func (g *gcmCryptor) EncryptChunk(h *FileHeader, chunk uint64, pt []byte) ([]byte, error) {
	a, err := newGCM(h.ContentKey)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(gcmNonceLen)
	if err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, pt, chunkAAD(chunk, h.Nonce)), nil
}

// --- SIV_CTRMAC ----------------------------------------------------------
//
// header: nonce(16) | AES-CTR(encKey, payload(40)) | HMAC-SHA256(macKey, nonce|ct)  = 88 bytes
// chunk:  nonce(16) | AES-CTR(contentKey, data) | HMAC-SHA256(macKey, headerNonce|chunkNo(8,BE)|nonce|ct)

type ctrmacCryptor struct {
	enc cipher.Block
	mac []byte
}

const (
	ctrNonceLen = 16
	macLen      = 32
)

func newCTRMACCryptor(k *Masterkey) (*ctrmacCryptor, error) {
	b, err := aes.NewCipher(k.enc)
	if err != nil {
		return nil, err
	}
	return &ctrmacCryptor{enc: b, mac: k.mac}, nil
}

func (c *ctrmacCryptor) HeaderSize() int    { return ctrNonceLen + 40 + macLen }
func (c *ctrmacCryptor) ChunkOverhead() int { return ctrNonceLen + macLen }

func (c *ctrmacCryptor) NewHeader() (*FileHeader, error) { return newHeader(ctrNonceLen) }

func (c *ctrmacCryptor) hmac(parts ...[]byte) []byte {
	m := hmac.New(sha256.New, c.mac)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func (c *ctrmacCryptor) DecryptHeader(ct []byte) (*FileHeader, error) {
	if len(ct) != c.HeaderSize() {
		return nil, ErrContentAuth
	}
	nonce := ct[:ctrNonceLen]
	body := ct[ctrNonceLen : ctrNonceLen+40]
	if !hmac.Equal(c.hmac(nonce, body), ct[ctrNonceLen+40:]) {
		return nil, ErrContentAuth
	}
	pt := make([]byte, 40)
	cipher.NewCTR(c.enc, nonce).XORKeyStream(pt, body)
	key := append([]byte(nil), pt[8:]...)
	clear(pt)
	return &FileHeader{Nonce: append([]byte(nil), nonce...), ContentKey: key}, nil
}

func (c *ctrmacCryptor) EncryptHeader(h *FileHeader) ([]byte, error) {
	p := headerPayload(h)
	defer clear(p)
	body := make([]byte, len(p))
	cipher.NewCTR(c.enc, h.Nonce).XORKeyStream(body, p)
	out := append(append([]byte(nil), h.Nonce...), body...)
	return append(out, c.hmac(h.Nonce, body)...), nil
}

func chunkNo(chunk uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], chunk)
	return b[:]
}

func (c *ctrmacCryptor) DecryptChunk(h *FileHeader, chunk uint64, ct []byte) ([]byte, error) {
	if len(ct) < c.ChunkOverhead() {
		return nil, ErrContentAuth
	}
	nonce := ct[:ctrNonceLen]
	body := ct[ctrNonceLen : len(ct)-macLen]
	if !hmac.Equal(c.hmac(h.Nonce, chunkNo(chunk), nonce, body), ct[len(ct)-macLen:]) {
		return nil, ErrContentAuth
	}
	b, err := aes.NewCipher(h.ContentKey)
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(body))
	cipher.NewCTR(b, nonce).XORKeyStream(pt, body)
	return pt, nil
}

func (c *ctrmacCryptor) EncryptChunk(h *FileHeader, chunk uint64, pt []byte) ([]byte, error) {
	b, err := aes.NewCipher(h.ContentKey)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(ctrNonceLen)
	if err != nil {
		return nil, err
	}
	body := make([]byte, len(pt))
	cipher.NewCTR(b, nonce).XORKeyStream(body, pt)
	out := append(append([]byte(nil), nonce...), body...)
	return append(out, c.hmac(h.Nonce, chunkNo(chunk), nonce, body)...), nil
}
