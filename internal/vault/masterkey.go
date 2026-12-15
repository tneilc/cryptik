package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"

	"github.com/tneilc/cryptik/internal/primitive"
)

const (
	keyLen = 32
	// masterkeyFileVersion is the fixed "version" value in masterkey.cryptomator
	// for vault format 8 and later (the real format lives in vault.cryptomator).
	masterkeyFileVersion = 999
	defaultScryptCost    = 32768
	defaultScryptBlock   = 8
	maxScryptCost        = 1 << 20
)

// Masterkey holds the two 256-bit vault keys. Call Destroy when done.
type Masterkey struct {
	enc []byte // AES key: content headers, filename CTR half of SIV
	mac []byte // MAC key: filename S2V half of SIV, CTRMAC HMACs
}

// Raw returns encKey || macKey, the key that signs vault.cryptomator.
// The caller must clear the returned slice.
func (k *Masterkey) Raw() []byte {
	out := make([]byte, 0, 2*keyLen)
	out = append(out, k.enc...)
	return append(out, k.mac...)
}

// Destroy zeroes the key material. Go may have copied it elsewhere (GC moves,
// swap), so this is best effort.
func (k *Masterkey) Destroy() {
	clear(k.enc)
	clear(k.mac)
}

func generateMasterkey() (*Masterkey, error) {
	k := &Masterkey{enc: make([]byte, keyLen), mac: make([]byte, keyLen)}
	if _, err := rand.Read(k.enc); err != nil {
		return nil, err
	}
	if _, err := rand.Read(k.mac); err != nil {
		return nil, err
	}
	return k, nil
}

// masterkeyFile is the JSON layout of masterkey.cryptomator. []byte fields are
// standard base64, which matches Cryptomator's encoding.
type masterkeyFile struct {
	Version          int    `json:"version"`
	ScryptSalt       []byte `json:"scryptSalt"`
	ScryptCostParam  int    `json:"scryptCostParam"`
	ScryptBlockSize  int    `json:"scryptBlockSize"`
	PrimaryMasterKey []byte `json:"primaryMasterKey"`
	HmacMasterKey    []byte `json:"hmacMasterKey"`
	VersionMac       []byte `json:"versionMac"`
}

// deriveKEK runs scrypt over the NFC-normalized password, as Cryptomator does.
func deriveKEK(password, salt []byte, cost, block int) ([]byte, error) {
	pw := norm.NFC.Bytes(password)
	defer clear(pw)
	return scrypt.Key(pw, salt, cost, block, 1, keyLen)
}

func loadMasterkey(data, password []byte) (*Masterkey, error) {
	var f masterkeyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse masterkey file: %w", err)
	}
	if f.Version != masterkeyFileVersion {
		return nil, fmt.Errorf("%w: masterkey file version %d (only vault format 8 is supported; upgrade the vault with Cryptomator)",
			ErrUnsupportedFormat, f.Version)
	}
	if f.ScryptCostParam < 2 || f.ScryptCostParam > maxScryptCost || f.ScryptBlockSize < 1 || f.ScryptBlockSize > 64 {
		return nil, errors.New("masterkey file: scrypt parameters out of range")
	}
	kek, err := deriveKEK(password, f.ScryptSalt, f.ScryptCostParam, f.ScryptBlockSize)
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	enc, err := primitive.KeyUnwrap(kek, f.PrimaryMasterKey)
	if err != nil {
		return nil, ErrWrongPassword
	}
	mac, err := primitive.KeyUnwrap(kek, f.HmacMasterKey)
	if err != nil {
		clear(enc)
		return nil, ErrWrongPassword
	}
	if len(enc) != keyLen || len(mac) != keyLen {
		clear(enc)
		clear(mac)
		return nil, errors.New("masterkey file: unexpected key length")
	}
	return &Masterkey{enc: enc, mac: mac}, nil
}

func encodeMasterkey(k *Masterkey, password []byte, scryptCost int) ([]byte, error) {
	if scryptCost == 0 {
		scryptCost = defaultScryptCost
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	kek, err := deriveKEK(password, salt, scryptCost, defaultScryptBlock)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	wEnc, err := primitive.KeyWrap(kek, k.enc)
	if err != nil {
		return nil, err
	}
	wMac, err := primitive.KeyWrap(kek, k.mac)
	if err != nil {
		return nil, err
	}
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], masterkeyFileVersion)
	h := hmac.New(sha256.New, k.mac)
	h.Write(ver[:])

	return json.MarshalIndent(masterkeyFile{
		Version:          masterkeyFileVersion,
		ScryptSalt:       salt,
		ScryptCostParam:  scryptCost,
		ScryptBlockSize:  defaultScryptBlock,
		PrimaryMasterKey: wEnc,
		HmacMasterKey:    wMac,
		VersionMac:       h.Sum(nil),
	}, "", "  ")
}
