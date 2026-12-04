package pqcrypto

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// signingContext is the FIPS 204 / FIPS 205 context string for every kachow
// signature, so kachow signatures cannot be confused with signatures the same
// key made for another protocol.
const signingContext = "kachow/v1"

// componentMessage binds each component signature to the full composite
// algorithm name. Without this, an attacker could strip the ML-DSA part out of
// an "ml-dsa-65+ed25519" signature and present it as a valid signature for a
// plain "ml-dsa-65" key with the same key material (a "stripping" attack).
// The construction follows the idea of the IETF composite-signature drafts but
// is NOT wire compatible with them.
func componentMessage(alg string, msg []byte) []byte {
	out := make([]byte, 0, len(signingContext)+len(alg)+len(msg)+16)
	out = append(out, signingContext...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(alg)))
	out = append(out, alg...)
	out = append(out, msg...)
	return out
}

// PrivateKey is a composite private key.
type PrivateKey struct {
	alg   *Algorithm
	parts [][]byte
	pub   *PublicKey
}

// PublicKey is a composite public key.
type PublicKey struct {
	alg   *Algorithm
	parts [][]byte
}

// GenerateKey creates a fresh composite key pair.
func GenerateKey(alg *Algorithm) (*PrivateKey, error) {
	priv := &PrivateKey{alg: alg, pub: &PublicKey{alg: alg}}
	for _, c := range alg.parts {
		sk, pk, err := c.generate()
		if err != nil {
			return nil, fmt.Errorf("generate %s: %w", c.Name(), err)
		}
		priv.parts = append(priv.parts, sk)
		priv.pub.parts = append(priv.pub.parts, pk)
	}
	return priv, nil
}

// Algorithm returns the key's algorithm.
func (k *PrivateKey) Algorithm() *Algorithm { return k.alg }

// Public returns the matching public key.
func (k *PrivateKey) Public() *PublicKey { return k.pub }

// Sign produces a composite signature: every component signs the message.
func (k *PrivateKey) Sign(msg []byte) ([]byte, error) {
	m := componentMessage(k.alg.name, msg)
	var sigs [][]byte
	for i, c := range k.alg.parts {
		s, err := c.sign(k.parts[i], m)
		if err != nil {
			return nil, fmt.Errorf("sign with %s: %w", c.Name(), err)
		}
		sigs = append(sigs, s)
	}
	return encodeParts(sigs), nil
}

// Algorithm returns the key's algorithm.
func (k *PublicKey) Algorithm() *Algorithm { return k.alg }

// Verify checks a composite signature. ALL components must verify.
func (k *PublicKey) Verify(msg, sig []byte) error {
	sigs, err := decodeParts(sig, len(k.alg.parts))
	if err != nil {
		return fmt.Errorf("malformed %s signature: %w", k.alg.name, err)
	}
	m := componentMessage(k.alg.name, msg)
	for i, c := range k.alg.parts {
		if !c.verify(k.parts[i], m, sigs[i]) {
			return fmt.Errorf("%s component of %s signature is invalid", c.Name(), k.alg.name)
		}
	}
	return nil
}

// KeyID is a stable fingerprint of the public key: sha256(alg || 0x00 || key).
func (k *PublicKey) KeyID() string {
	h := sha256.New()
	h.Write([]byte(k.alg.name))
	h.Write([]byte{0})
	h.Write(encodeParts(k.parts))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Equal reports whether two public keys are identical.
func (k *PublicKey) Equal(o *PublicKey) bool { return o != nil && k.KeyID() == o.KeyID() }

func newPublicKey(alg *Algorithm, raw []byte) (*PublicKey, error) {
	parts, err := decodeParts(raw, len(alg.parts))
	if err != nil {
		return nil, err
	}
	for i, c := range alg.parts {
		if len(parts[i]) != c.PublicKeySize() {
			return nil, fmt.Errorf("%s public key: got %d bytes, want %d", c.Name(), len(parts[i]), c.PublicKeySize())
		}
	}
	return &PublicKey{alg: alg, parts: parts}, nil
}

func newPrivateKey(alg *Algorithm, raw []byte) (*PrivateKey, error) {
	parts, err := decodeParts(raw, len(alg.parts))
	if err != nil {
		return nil, err
	}
	priv := &PrivateKey{alg: alg, parts: parts, pub: &PublicKey{alg: alg}}
	for i, c := range alg.parts {
		pk, err := c.publicFromPrivate(parts[i])
		if err != nil {
			return nil, err
		}
		priv.pub.parts = append(priv.pub.parts, pk)
	}
	return priv, nil
}

// encodeParts concatenates byte strings, each prefixed with a 4-byte length.
func encodeParts(parts [][]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

func decodeParts(b []byte, want int) ([][]byte, error) {
	var parts [][]byte
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("truncated length prefix")
		}
		n := binary.BigEndian.Uint32(b)
		b = b[4:]
		if uint64(n) > uint64(len(b)) {
			return nil, errors.New("length prefix exceeds data")
		}
		parts = append(parts, b[:n])
		b = b[n:]
	}
	if len(parts) != want {
		return nil, fmt.Errorf("expected %d components, found %d", want, len(parts))
	}
	return parts, nil
}
