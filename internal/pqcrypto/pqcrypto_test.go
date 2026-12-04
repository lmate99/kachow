package pqcrypto

import (
	"bytes"
	"encoding/pem"
	"strings"
	"testing"
)

func TestSignVerifyAllComponentsAndComposites(t *testing.T) {
	names := []string{
		"ml-dsa-44", "ml-dsa-65", "ml-dsa-87",
		"slh-dsa-sha2-128f", "slh-dsa-shake-128f",
		DefaultAlgorithm,
		"ml-dsa-65+slh-dsa-sha2-128f",
		"ml-dsa-87+slh-dsa-shake-128f+ed25519",
	}
	if !testing.Short() {
		names = append(names, "slh-dsa-sha2-128s") // slow signing
	}
	msg := []byte("hello container")
	for _, n := range names {
		t.Run(n, func(t *testing.T) {
			alg, err := ParseAlgorithm(n)
			if err != nil {
				t.Fatal(err)
			}
			k, err := GenerateKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := k.Sign(msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != alg.SignatureSize() {
				t.Errorf("signature size %d, want %d", len(sig), alg.SignatureSize())
			}
			if err := k.Public().Verify(msg, sig); err != nil {
				t.Fatalf("valid signature rejected: %v", err)
			}
			if err := k.Public().Verify([]byte("other message"), sig); err == nil {
				t.Fatal("signature over a different message accepted")
			}
		})
	}
}

func TestCompositeRequiresEveryComponent(t *testing.T) {
	alg, _ := ParseAlgorithm("ml-dsa-65+ed25519")
	k, _ := GenerateKey(alg)
	msg := []byte("payload")
	sig, _ := k.Sign(msg)

	parts, err := decodeParts(sig, 2)
	if err != nil {
		t.Fatal(err)
	}
	for i := range parts {
		bad := make([][]byte, len(parts))
		for j := range parts {
			bad[j] = bytes.Clone(parts[j])
		}
		bad[i][0] ^= 0xff // corrupt only one component
		err := k.Public().Verify(msg, encodeParts(bad))
		if err == nil {
			t.Fatalf("composite accepted with component %d corrupted", i)
		}
	}
}

// A component signature lifted from a hybrid signature must not verify as a
// standalone signature under the same key material.
func TestStrippingAttackFails(t *testing.T) {
	hybridAlg, _ := ParseAlgorithm("ml-dsa-65+ed25519")
	hybrid, _ := GenerateKey(hybridAlg)
	msg := []byte("payload")
	sig, _ := hybrid.Sign(msg)
	parts, _ := decodeParts(sig, 2)

	soloAlg, _ := ParseAlgorithm("ml-dsa-65")
	soloPub := &PublicKey{alg: soloAlg, parts: [][]byte{hybrid.Public().parts[0]}}
	if err := soloPub.Verify(msg, encodeParts([][]byte{parts[0]})); err == nil {
		t.Fatal("stripped ML-DSA component verified as a standalone ml-dsa-65 signature")
	}
}

func TestParseAlgorithmRejects(t *testing.T) {
	for _, n := range []string{"", "ed25519", "rsa", "ml-dsa-65+ml-dsa-87", "ml-dsa-65+"} {
		if _, err := ParseAlgorithm(n); err == nil {
			t.Errorf("ParseAlgorithm(%q) succeeded, want error", n)
		}
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	alg, _ := ParseAlgorithm("ml-dsa-44+slh-dsa-sha2-128f+ed25519")
	k, _ := GenerateKey(alg)

	pubPEM := MarshalPublicKey(k.Public())
	pub, err := ParsePublicKey(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(k.Public()) {
		t.Fatal("public key changed in round trip")
	}

	for _, pw := range []string{"", "correct horse"} {
		privPEM, err := MarshalPrivateKey(k, []byte(pw))
		if err != nil {
			t.Fatal(err)
		}
		if got := PrivateKeyEncrypted(privPEM); got != (pw != "") {
			t.Fatalf("encrypted=%v for password %q", got, pw)
		}
		if blk, _ := pem.Decode(privPEM); pw != "" && bytes.Contains(blk.Bytes, k.parts[0]) {
			t.Fatal("encrypted key file contains plaintext key material")
		}
		k2, err := ParsePrivateKey(privPEM, []byte(pw))
		if err != nil {
			t.Fatal(err)
		}
		if !k2.Public().Equal(k.Public()) {
			t.Fatal("private key changed in round trip")
		}
		sig, _ := k2.Sign([]byte("x"))
		if err := pub.Verify([]byte("x"), sig); err != nil {
			t.Fatal(err)
		}
		if pw != "" {
			if _, err := ParsePrivateKey(privPEM, []byte("wrong")); err == nil {
				t.Fatal("wrong password accepted")
			}
			if _, err := ParsePrivateKey(privPEM, nil); err != ErrPasswordRequired {
				t.Fatalf("missing password: got %v", err)
			}
			// Swapping the algorithm header must fail authentication.
			swapped := strings.Replace(string(privPEM), "Algorithm: "+alg.Name(), "Algorithm: ml-dsa-87+slh-dsa-sha2-128f+ed25519", 1)
			if _, err := ParsePrivateKey([]byte(swapped), []byte(pw)); err == nil {
				t.Fatal("algorithm header swap not detected")
			}
		}
	}
}
