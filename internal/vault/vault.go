// Package vault opens Cryptomator vaults (format 8): it loads the masterkey,
// verifies vault.cryptomator and provides the name and content cryptors.
package vault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

var (
	ErrWrongPassword     = errors.New("wrong password")
	ErrNotAVault         = errors.New("not a Cryptomator vault")
	ErrUnsupportedFormat = errors.New("unsupported vault")
)

// Vault is an unlocked vault. Close it to wipe the keys.
type Vault struct {
	Dir     string
	Config  Config
	Names   *NameCryptor
	Content ContentCryptor
	key     *Masterkey
}

// IsVault reports whether dir looks like a Cryptomator vault, without
// needing a password. Used to decide whether to offer "Unlock".
func IsVault(dir string) bool {
	for _, f := range []string{ConfigFile, MasterkeyFile} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || !st.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// Open unlocks the vault in dir with password. The caller may clear password
// afterwards.
func Open(dir string, password []byte) (*Vault, error) {
	raw, err := readVaultFile(filepath.Join(dir, ConfigFile))
	if errors.Is(err, fs.ErrNotExist) {
		if _, err2 := os.Stat(filepath.Join(dir, MasterkeyFile)); err2 == nil {
			return nil, fmt.Errorf("%w: no %s, this is an older vault format; upgrade it with Cryptomator first",
				ErrUnsupportedFormat, ConfigFile)
		}
		return nil, ErrNotAVault
	}
	if err != nil {
		return nil, err
	}
	tok, err := parseJWT(string(raw))
	if err != nil {
		return nil, err
	}
	mkName, err := tok.masterkeyFilename()
	if err != nil {
		return nil, err
	}
	mkData, err := readVaultFile(filepath.Join(dir, mkName))
	if err != nil {
		return nil, fmt.Errorf("read masterkey: %w", err)
	}
	key, err := loadMasterkey(mkData, password)
	if err != nil {
		return nil, err
	}
	v, err := newVault(dir, tok, key)
	if err != nil {
		key.Destroy()
		return nil, err
	}
	return v, nil
}

func newVault(dir string, tok *jwt, key *Masterkey) (*Vault, error) {
	rawKey := key.Raw()
	defer clear(rawKey)
	if err := tok.verify(rawKey); err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(tok.payload, &cfg); err != nil {
		return nil, fmt.Errorf("vault.cryptomator payload: %w", err)
	}
	if cfg.Format != supportedFormat {
		return nil, fmt.Errorf("%w: vault format %d (only %d is supported)", ErrUnsupportedFormat, cfg.Format, supportedFormat)
	}
	if cfg.ShorteningThreshold <= 0 {
		cfg.ShorteningThreshold = defaultShorteningThreshold
	}
	names, err := newNameCryptor(key)
	if err != nil {
		return nil, err
	}
	var content ContentCryptor
	switch cfg.CipherCombo {
	case CipherComboGCM:
		content, err = newGCMCryptor(key)
	case CipherComboCTRMAC:
		content, err = newCTRMACCryptor(key)
	default:
		return nil, fmt.Errorf("%w: cipher combo %q", ErrUnsupportedFormat, cfg.CipherCombo)
	}
	if err != nil {
		return nil, err
	}
	return &Vault{Dir: dir, Config: cfg, Names: names, Content: content, key: key}, nil
}

func (v *Vault) Close() {
	if v.key != nil {
		v.key.Destroy()
		v.key = nil
	}
	v.Names, v.Content = nil, nil
}

// DataPath returns the absolute storage folder of the directory with dirID.
func (v *Vault) DataPath(dirID string) string {
	return filepath.Join(v.Dir, DataDir, filepath.FromSlash(v.Names.HashDirID(dirID)))
}

func (v *Vault) EncryptContent(plaintext []byte) ([]byte, error) {
	h, err := v.Content.NewHeader()
	if err != nil {
		return nil, err
	}
	defer h.Destroy()
	out, err := v.Content.EncryptHeader(h)
	if err != nil {
		return nil, err
	}
	for i := uint64(0); len(plaintext) > 0; i++ {
		n := min(len(plaintext), CleartextChunkSize)
		ct, err := v.Content.EncryptChunk(h, i, plaintext[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, ct...)
		plaintext = plaintext[n:]
	}
	return out, nil
}

func (v *Vault) DecryptContent(ciphertext []byte) ([]byte, error) {
	hs := v.Content.HeaderSize()
	if len(ciphertext) < hs {
		return nil, ErrContentAuth
	}
	h, err := v.Content.DecryptHeader(ciphertext[:hs])
	if err != nil {
		return nil, err
	}
	defer h.Destroy()
	var out []byte
	rest := ciphertext[hs:]
	full := CiphertextChunkSize(v.Content)
	for i := uint64(0); len(rest) > 0; i++ {
		n := min(len(rest), full)
		pt, err := v.Content.DecryptChunk(h, i, rest[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, pt...)
		rest = rest[n:]
	}
	return out, nil
}

// CreateOptions tunes Create. The zero value matches Cryptomator's defaults.
type CreateOptions struct {
	CipherCombo string // default SIV_GCM
	ScryptCost  int    // default 32768; tests use a lower value
}

// Create initializes an empty format 8 vault in dir (created if missing).
func Create(dir string, password []byte, opts CreateOptions) error {
	if opts.CipherCombo == "" {
		opts.CipherCombo = CipherComboGCM
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if ents, err := os.ReadDir(dir); err != nil {
		return err
	} else if len(ents) > 0 {
		return fmt.Errorf("create vault: %s is not empty", dir)
	}
	key, err := generateMasterkey()
	if err != nil {
		return err
	}
	defer key.Destroy()

	mk, err := encodeMasterkey(key, password, opts.ScryptCost)
	if err != nil {
		return err
	}
	cfg := Config{
		Format:              supportedFormat,
		ShorteningThreshold: defaultShorteningThreshold,
		Jti:                 newUUID(),
		CipherCombo:         opts.CipherCombo,
	}
	rawKey := key.Raw()
	defer clear(rawKey)
	token, err := signConfig(cfg, masterkeyKidPrefix+MasterkeyFile, rawKey)
	if err != nil {
		return err
	}
	tok, err := parseJWT(token)
	if err != nil {
		return err
	}
	v, err := newVault(dir, tok, key)
	if err != nil {
		return err
	}
	rootPath := v.DataPath(RootDirID)
	backup, err := v.EncryptContent([]byte(RootDirID))
	if err != nil {
		return err
	}
	if err := writeNewExclusive(filepath.Join(dir, MasterkeyFile), mk, 0o600); err != nil {
		return err
	}
	if err := writeNewExclusive(filepath.Join(dir, ConfigFile), []byte(token), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(rootPath, 0o700); err != nil {
		return err
	}
	return writeNewExclusive(filepath.Join(rootPath, DirIDBackup), backup, 0o600)
}

// writeNewExclusive creates a new file without following symlinks or
// overwriting an existing entry, fsyncs it and closes it.
func writeNewExclusive(p string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(p)
	}
	return err
}

// NewDirID returns a fresh directory ID (a random UUID, as Cryptomator uses).
func NewDirID() string { return newUUID() }

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
