package pqcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
)

// PEM block types and headers used by kachow key files.
const (
	pemPublic  = "KACHOW PUBLIC KEY"
	pemPrivate = "KACHOW PRIVATE KEY"

	hdrAlgorithm  = "Algorithm"
	hdrKeyID      = "Key-Id"
	hdrKDF        = "Kdf"
	hdrIterations = "Kdf-Iterations"
	hdrSalt       = "Kdf-Salt"
	hdrNonce      = "Nonce"

	kdfName = "pbkdf2-sha256+aes-256-gcm"
	// OWASP (2023) recommendation for PBKDF2-HMAC-SHA256.
	kdfIterations = 600_000
)

// MarshalPublicKey encodes a public key as PEM.
func MarshalPublicKey(k *PublicKey) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type: pemPublic,
		Headers: map[string]string{
			hdrAlgorithm: k.alg.name,
			hdrKeyID:     k.KeyID(),
		},
		Bytes: encodeParts(k.parts),
	})
}

// ParsePublicKey decodes a PEM public key.
func ParsePublicKey(data []byte) (*PublicKey, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != pemPublic {
		return nil, fmt.Errorf("not a %q PEM block", pemPublic)
	}
	alg, err := ParseAlgorithm(b.Headers[hdrAlgorithm])
	if err != nil {
		return nil, err
	}
	return newPublicKey(alg, b.Bytes)
}

// MarshalPrivateKey encodes a private key as PEM. A non-empty password
// encrypts the key with AES-256-GCM using a PBKDF2-SHA256 derived key; the
// algorithm name is authenticated as associated data so it cannot be swapped.
// An empty password stores the key unencrypted.
func MarshalPrivateKey(k *PrivateKey, password []byte) ([]byte, error) {
	raw := encodeParts(k.parts)
	hdr := map[string]string{hdrAlgorithm: k.alg.name, hdrKeyID: k.pub.KeyID()}
	if len(password) > 0 {
		salt := make([]byte, 16)
		nonce := make([]byte, 12)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		aead, err := keyAEAD(password, salt, kdfIterations)
		if err != nil {
			return nil, err
		}
		raw = aead.Seal(nil, nonce, raw, []byte(k.alg.name))
		hdr[hdrKDF] = kdfName
		hdr[hdrIterations] = strconv.Itoa(kdfIterations)
		hdr[hdrSalt] = base64.StdEncoding.EncodeToString(salt)
		hdr[hdrNonce] = base64.StdEncoding.EncodeToString(nonce)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Headers: hdr, Bytes: raw}), nil
}

// ErrPasswordRequired is returned when an encrypted key is loaded without a password.
var ErrPasswordRequired = errors.New("private key is encrypted: a password is required")

// PrivateKeyEncrypted reports whether a PEM private key is password protected.
func PrivateKeyEncrypted(data []byte) bool {
	b, _ := pem.Decode(data)
	return b != nil && b.Headers[hdrKDF] != ""
}

// ParsePrivateKey decodes (and if needed decrypts) a PEM private key.
func ParsePrivateKey(data, password []byte) (*PrivateKey, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != pemPrivate {
		return nil, fmt.Errorf("not a %q PEM block", pemPrivate)
	}
	alg, err := ParseAlgorithm(b.Headers[hdrAlgorithm])
	if err != nil {
		return nil, err
	}
	raw := b.Bytes
	if kdf := b.Headers[hdrKDF]; kdf != "" {
		if kdf != kdfName {
			return nil, fmt.Errorf("unsupported key encryption %q", kdf)
		}
		if len(password) == 0 {
			return nil, ErrPasswordRequired
		}
		iter, err := strconv.Atoi(b.Headers[hdrIterations])
		if err != nil || iter < 100_000 {
			return nil, fmt.Errorf("invalid %s header", hdrIterations)
		}
		salt, err1 := base64.StdEncoding.DecodeString(b.Headers[hdrSalt])
		nonce, err2 := base64.StdEncoding.DecodeString(b.Headers[hdrNonce])
		if err1 != nil || err2 != nil || len(salt) < 16 || len(nonce) != 12 {
			return nil, errors.New("invalid key encryption headers")
		}
		aead, err := keyAEAD(password, salt, iter)
		if err != nil {
			return nil, err
		}
		raw, err = aead.Open(nil, nonce, raw, []byte(alg.name))
		if err != nil {
			return nil, errors.New("wrong password or corrupted private key")
		}
	}
	return newPrivateKey(alg, raw)
}

func keyAEAD(password, salt []byte, iter int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, string(password), salt, iter, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
