package vault

import (
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/tneilc/cryptik/internal/primitive"
)

// On-disk names used inside a format 8 vault.
const (
	DataDir       = "d"
	EncryptedExt  = ".c9r"
	ShortenedExt  = ".c9s"
	DirFile       = "dir.c9r"
	DirIDBackup   = "dirid.c9r"
	SymlinkFile   = "symlink.c9r"
	ContentsFile  = "contents.c9r"
	LongNameFile  = "name.c9s"
	ConfigFile    = "vault.cryptomator"
	MasterkeyFile = "masterkey.cryptomator"
	RootDirID     = ""
)

// ErrBadName is returned for ciphertext names that do not decrypt.
var ErrBadName = errors.New("invalid encrypted name")

// NameCryptor encrypts file names and hashes directory IDs with AES-SIV.
type NameCryptor struct {
	siv *primitive.SIV
}

func newNameCryptor(k *Masterkey) (*NameCryptor, error) {
	s, err := primitive.NewSIV(k.enc, k.mac)
	if err != nil {
		return nil, err
	}
	return &NameCryptor{siv: s}, nil
}

// HashDirID returns the path of a directory's storage folder relative to the
// vault's d/ folder, e.g. "AB/CDEFGHIJKLMNOPQRSTUVWXYZ234567".
func (n *NameCryptor) HashDirID(dirID string) string {
	sum := sha1.Sum(n.siv.Seal([]byte(dirID)))
	h := base32.StdEncoding.EncodeToString(sum[:])
	return h[:2] + "/" + h[2:]
}

// EncryptName returns the base64url ciphertext of name (without extension),
// bound to the parent directory's ID.
func (n *NameCryptor) EncryptName(name, parentDirID string) string {
	ct := n.siv.Seal(norm.NFC.Bytes([]byte(name)), []byte(parentDirID))
	return base64.URLEncoding.EncodeToString(ct)
}

// DecryptName reverses EncryptName. enc must not include the .c9r extension.
func (n *NameCryptor) DecryptName(enc, parentDirID string) (string, error) {
	ct, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(enc, "="))
	if err != nil {
		return "", ErrBadName
	}
	pt, err := n.siv.Open(ct, []byte(parentDirID))
	if err != nil {
		return "", ErrBadName
	}
	// Authentic, but not usable as a file name here (only someone with the
	// vault key could have made it): refuse rather than confuse the kernel.
	name := string(pt)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", ErrBadName
	}
	return name, nil
}

// ShortenName returns the .c9s folder name used when an encrypted name
// (including its .c9r extension) exceeds the vault's shortening threshold.
func ShortenName(longName string) string {
	sum := sha1.Sum([]byte(longName))
	return base64.URLEncoding.EncodeToString(sum[:]) + ShortenedExt
}
