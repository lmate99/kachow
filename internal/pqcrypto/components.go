package pqcrypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func init() {
	register(mldsaComponent{"ml-dsa-44", mldsa.MLDSA44()})
	register(mldsaComponent{"ml-dsa-65", mldsa.MLDSA65()})
	register(mldsaComponent{"ml-dsa-87", mldsa.MLDSA87()})
	for _, id := range []slhdsa.ID{
		slhdsa.SHA2_128s, slhdsa.SHA2_128f, slhdsa.SHAKE_128s, slhdsa.SHAKE_128f,
		slhdsa.SHA2_192s, slhdsa.SHA2_192f, slhdsa.SHAKE_192s, slhdsa.SHAKE_192f,
		slhdsa.SHA2_256s, slhdsa.SHA2_256f, slhdsa.SHAKE_256s, slhdsa.SHAKE_256f,
	} {
		register(slhdsaComponent{id})
	}
	register(ed25519Component{})
}

// ---------------------------------------------------------------- ML-DSA (FIPS 204)

type mldsaComponent struct {
	name   string
	params mldsa.Parameters
}

func (c mldsaComponent) Name() string       { return c.name }
func (c mldsaComponent) Family() string     { return "lattice (ML-DSA)" }
func (c mldsaComponent) PQ() bool           { return true }
func (c mldsaComponent) PublicKeySize() int { return c.params.PublicKeySize() }
func (c mldsaComponent) SignatureSize() int { return c.params.SignatureSize() }

// The private key is stored as the 32-byte FIPS 204 seed.
func (c mldsaComponent) generate() ([]byte, []byte, error) {
	sk, err := mldsa.GenerateKey(c.params)
	if err != nil {
		return nil, nil, err
	}
	return sk.Bytes(), sk.PublicKey().Bytes(), nil
}

func (c mldsaComponent) publicFromPrivate(priv []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(c.params, priv)
	if err != nil {
		return nil, err
	}
	return sk.PublicKey().Bytes(), nil
}

func (c mldsaComponent) sign(priv, msg []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(c.params, priv)
	if err != nil {
		return nil, err
	}
	// Hedged (randomized) signing, as recommended by FIPS 204.
	return sk.Sign(rand.Reader, msg, &mldsa.Options{Context: signingContext})
}

func (c mldsaComponent) verify(pub, msg, sig []byte) bool {
	pk, err := mldsa.NewPublicKey(c.params, pub)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: signingContext}) == nil
}

// ---------------------------------------------------------------- SLH-DSA (FIPS 205)

type slhdsaComponent struct{ id slhdsa.ID }

func (c slhdsaComponent) Name() string   { return strings.ToLower(c.id.String()) }
func (c slhdsaComponent) Family() string { return "hash-based (SLH-DSA)" }
func (c slhdsaComponent) PQ() bool       { return true }

func (c slhdsaComponent) PublicKeySize() int {
	return int(c.id.Scheme().PublicKeySize())
}

func (c slhdsaComponent) SignatureSize() int {
	return int(c.id.Scheme().SignatureSize())
}

func (c slhdsaComponent) generate() ([]byte, []byte, error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, c.id)
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return privBytes, pubBytes, nil
}

func (c slhdsaComponent) privateKey(priv []byte) (*slhdsa.PrivateKey, error) {
	sk := &slhdsa.PrivateKey{ID: c.id}
	if err := sk.UnmarshalBinary(priv); err != nil {
		return nil, fmt.Errorf("%s private key: %w", c.Name(), err)
	}
	return sk, nil
}

func (c slhdsaComponent) publicFromPrivate(priv []byte) ([]byte, error) {
	sk, err := c.privateKey(priv)
	if err != nil {
		return nil, err
	}
	pk := sk.PublicKey()
	return pk.MarshalBinary()
}

func (c slhdsaComponent) sign(priv, msg []byte) ([]byte, error) {
	sk, err := c.privateKey(priv)
	if err != nil {
		return nil, err
	}
	return slhdsa.SignRandomized(sk, rand.Reader, slhdsa.NewMessage(msg), []byte(signingContext))
}

func (c slhdsaComponent) verify(pub, msg, sig []byte) bool {
	pk := &slhdsa.PublicKey{ID: c.id}
	if err := pk.UnmarshalBinary(pub); err != nil {
		return false
	}
	return slhdsa.Verify(pk, slhdsa.NewMessage(msg), sig, []byte(signingContext))
}

// ---------------------------------------------------------------- Ed25519 (classical)

type ed25519Component struct{}

func (ed25519Component) Name() string       { return "ed25519" }
func (ed25519Component) Family() string     { return "elliptic curve (classical)" }
func (ed25519Component) PQ() bool           { return false }
func (ed25519Component) PublicKeySize() int { return ed25519.PublicKeySize }
func (ed25519Component) SignatureSize() int { return ed25519.SignatureSize }

// The private key is stored as the 32-byte RFC 8032 seed.
func (ed25519Component) generate() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv.Seed(), pub, nil
}

func (ed25519Component) publicFromPrivate(priv []byte) ([]byte, error) {
	if len(priv) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 private key: bad seed length %d", len(priv))
	}
	return ed25519.NewKeyFromSeed(priv).Public().(ed25519.PublicKey), nil
}

func (ed25519Component) sign(priv, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 private key: bad seed length %d", len(priv))
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(priv), msg), nil
}

func (ed25519Component) verify(pub, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}
