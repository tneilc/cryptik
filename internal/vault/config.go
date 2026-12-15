package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"
)

const (
	CipherComboGCM    = "SIV_GCM"
	CipherComboCTRMAC = "SIV_CTRMAC"

	supportedFormat            = 8
	defaultShorteningThreshold = 220
	masterkeyKidPrefix         = "masterkeyfile:"
)

// Config is the payload of vault.cryptomator.
type Config struct {
	Format              int    `json:"format"`
	ShorteningThreshold int    `json:"shorteningThreshold"`
	Jti                 string `json:"jti"`
	CipherCombo         string `json:"cipherCombo"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ,omitempty"`
}

var b64url = base64.RawURLEncoding

type jwt struct {
	header       jwtHeader
	payload      []byte
	signingInput string
	signature    []byte
}

func parseJWT(token string) (*jwt, error) {
	token = strings.TrimSpace(token)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("vault.cryptomator: not a JWT")
	}
	hb, err := b64url.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("vault.cryptomator header: %w", err)
	}
	var h jwtHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, fmt.Errorf("vault.cryptomator header: %w", err)
	}
	payload, err := b64url.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("vault.cryptomator payload: %w", err)
	}
	sig, err := b64url.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("vault.cryptomator signature: %w", err)
	}
	return &jwt{header: h, payload: payload, signingInput: parts[0] + "." + parts[1], signature: sig}, nil
}

func jwtHash(alg string) (func() hash.Hash, error) {
	switch alg {
	case "HS256":
		return sha256.New, nil
	case "HS384":
		return sha512.New384, nil
	case "HS512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("vault.cryptomator: unsupported signature algorithm %q", alg)
}

func (t *jwt) verify(key []byte) error {
	hf, err := jwtHash(t.header.Alg)
	if err != nil {
		return err
	}
	m := hmac.New(hf, key)
	m.Write([]byte(t.signingInput))
	if !hmac.Equal(m.Sum(nil), t.signature) {
		return errors.New("vault.cryptomator: signature does not match masterkey (file tampered or from another vault)")
	}
	return nil
}

// masterkeyFilename extracts the masterkey file name from the kid header,
// refusing anything that is not a plain file name inside the vault.
func (t *jwt) masterkeyFilename() (string, error) {
	kid := t.header.Kid
	if !strings.HasPrefix(kid, masterkeyKidPrefix) {
		return "", fmt.Errorf("%w: key loader %q (only password vaults are supported, not Cryptomator Hub)",
			ErrUnsupportedFormat, kid)
	}
	name := strings.TrimPrefix(kid, masterkeyKidPrefix)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("vault.cryptomator: invalid masterkey file name %q", name)
	}
	return name, nil
}

func signConfig(cfg Config, kid string, key []byte) (string, error) {
	hb, err := json.Marshal(jwtHeader{Alg: "HS256", Kid: kid, Typ: "JWT"})
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	input := b64url.EncodeToString(hb) + "." + b64url.EncodeToString(pb)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(input))
	return input + "." + b64url.EncodeToString(m.Sum(nil)), nil
}
