package vault

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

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
	// maxScryptMemory bounds what a (possibly tampered) masterkey file can
	// make us allocate: scrypt needs 128*N*r bytes. Cryptomator uses 32 MiB.
	maxScryptMemory = 256 << 20
	// maxVaultFile bounds how much of vault.cryptomator and the masterkey
	// file we read: both are well under 1 KiB.
	maxVaultFile = 64 << 10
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
	// A copy: NFC.Bytes returns its input unchanged when it is already
	// normalized, and clearing that would wipe the caller's password.
	pw := norm.NFC.Append(nil, password...)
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
	if f.ScryptCostParam < 2 || f.ScryptCostParam > maxScryptCost || f.ScryptBlockSize < 1 || f.ScryptBlockSize > 64 ||
		f.ScryptCostParam&(f.ScryptCostParam-1) != 0 {
		return nil, errors.New("masterkey file: scrypt parameters out of range")
	}
	if 128*int64(f.ScryptCostParam)*int64(f.ScryptBlockSize) > maxScryptMemory {
		return nil, fmt.Errorf("masterkey file: scrypt parameters need %d MiB of memory, more than the %d MiB allowed",
			128*int64(f.ScryptCostParam)*int64(f.ScryptBlockSize)>>20, maxScryptMemory>>20)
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
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], uint32(f.Version))
	h := hmac.New(sha256.New, mac)
	h.Write(ver[:])
	if !hmac.Equal(h.Sum(nil), f.VersionMac) {
		clear(enc)
		clear(mac)
		return nil, errors.New("masterkey file: version MAC does not match")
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

// changePasswordMu serializes password changes so two of them can never
// race on the same vault directory.
var changePasswordMu sync.Mutex

// ChangePassword re-encrypts the masterkey file of the vault in dir with a
// new password. The keys themselves stay the same, so nothing else in the
// vault changes and it takes as long as one unlock.
//
// The new file is written next to the old one, read back and checked
// against the vault's signed config before it replaces the old one, so a
// failure at any point leaves the vault opening with the old password.
func ChangePassword(dir string, oldPassword, newPassword []byte) error {
	changePasswordMu.Lock()
	defer changePasswordMu.Unlock()

	raw, err := readVaultFile(filepath.Join(dir, ConfigFile))
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotAVault
	}
	if err != nil {
		return err
	}
	tok, err := parseJWT(string(raw))
	if err != nil {
		return err
	}
	mkName, err := tok.masterkeyFilename()
	if err != nil {
		return err
	}
	mkPath := filepath.Join(dir, mkName)
	old, err := readVaultFile(mkPath)
	if err != nil {
		return fmt.Errorf("read masterkey: %w", err)
	}
	key, err := loadMasterkey(old, oldPassword)
	if err != nil {
		return err
	}
	defer key.Destroy()
	var f masterkeyFile
	if err := json.Unmarshal(old, &f); err != nil {
		return err
	}
	data, err := encodeMasterkey(key, newPassword, max(f.ScryptCostParam, defaultScryptCost))
	if err != nil {
		return err
	}

	tmp, err := writeTempSynced(dir, ".cryptik-new-*", data)
	if err != nil {
		return err
	}
	if err := verifyMasterkeyFile(tmp, newPassword, key, tok); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("new masterkey file did not verify, password unchanged: %w", err)
	}
	if err := os.Rename(tmp, mkPath); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

// writeTempSynced creates a unique file in dir, writes data, fsyncs it and
// closes it. It returns the file's path.
func writeTempSynced(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// syncDir flushes a directory entry after a rename, best effort (some
// filesystems do not support fsync on directories).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// verifyMasterkeyFile checks that the file at p opens with password, holds
// key, and that key signs the vault config.
func verifyMasterkeyFile(p string, password []byte, key *Masterkey, tok *jwt) error {
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	got, err := loadMasterkey(data, password)
	if err != nil {
		return err
	}
	defer got.Destroy()
	a, b := key.Raw(), got.Raw()
	defer clear(a)
	defer clear(b)
	if !hmac.Equal(a, b) {
		return errors.New("key mismatch")
	}
	return tok.verify(b)
}

// readVaultFile reads a small vault metadata file, refusing huge ones.
func readVaultFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxVaultFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxVaultFile {
		return nil, fmt.Errorf("%s: unexpectedly large", filepath.Base(p))
	}
	return b, nil
}
