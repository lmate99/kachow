// Package envelope defines what kachow signs and how the signature is packaged.
//
// The signed payload is an in-toto Statement v1 and the signature container is
// a DSSE envelope (https://github.com/secure-systems-lab/dsse), the same
// standard formats Sigstore and in-toto use. Only the signature algorithms are
// new, so the bundle is easy to inspect with ordinary JSON tooling.
package envelope

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/lmate99/kachow/internal/pqcrypto"
)

const (
	// BundleMediaType is the media type of a kachow bundle (a DSSE envelope).
	BundleMediaType = "application/vnd.kachow.bundle.v1+json"
	// PayloadType is the DSSE payload type of an in-toto statement.
	PayloadType = "application/vnd.in-toto+json"
	// StatementType is the in-toto Statement v1 type.
	StatementType = "https://in-toto.io/Statement/v1"
	// PredicateType identifies a kachow container signature predicate.
	PredicateType = "urn:kachow:container-signature:v1"
)

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"` // base64 in JSON, per DSSE
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature. Algorithm is informational only: the
// verifier always uses the algorithm of the public key it trusts.
type Signature struct {
	KeyID     string `json:"keyid"`
	Algorithm string `json:"algorithm,omitempty"`
	Sig       []byte `json:"sig"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// Subject identifies the signed artifact by digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Predicate carries the details of a container signature.
type Predicate struct {
	// Images lists every image covered by the signature: one entry for a
	// single image, one per platform for a multi-arch index. The config digest
	// (the Docker/Podman "image ID") lets an image be verified after it has
	// been through `docker save`, `podman save` or a local image cache, where
	// manifest digests change but the config digest does not.
	Images []ImageRef `json:"images"`
	// Annotations are optional signer-supplied key/value claims (-a k=v).
	Annotations map[string]string `json:"annotations,omitempty"`
	// SignedAt is the signer's clock. It is a claim, not a trusted timestamp.
	SignedAt time.Time `json:"signedAt"`
}

// ImageRef identifies one image (one platform).
type ImageRef struct {
	Platform       string `json:"platform,omitempty"`
	ManifestDigest string `json:"manifestDigest"`
	ConfigDigest   string `json:"configDigest"`
}

// PAE is the DSSE pre-authentication encoding: what is actually signed.
func PAE(payloadType string, payload []byte) []byte {
	b := []byte("DSSEv1 ")
	b = strconv.AppendInt(b, int64(len(payloadType)), 10)
	b = append(b, ' ')
	b = append(b, payloadType...)
	b = append(b, ' ')
	b = strconv.AppendInt(b, int64(len(payload)), 10)
	b = append(b, ' ')
	b = append(b, payload...)
	return b
}

// Sign serializes the statement and wraps it in a signed DSSE envelope.
func Sign(st *Statement, key *pqcrypto.PrivateKey) (*Envelope, error) {
	payload, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(PAE(PayloadType, payload))
	if err != nil {
		return nil, err
	}
	return &Envelope{
		PayloadType: PayloadType,
		Payload:     payload,
		Signatures: []Signature{{
			KeyID:     key.Public().KeyID(),
			Algorithm: key.Algorithm().Name(),
			Sig:       sig,
		}},
	}, nil
}

// ErrNoValidSignature means no signature in the envelope verified with any trusted key.
var ErrNoValidSignature = errors.New("no signature verified with the trusted key(s)")

// Verify checks the envelope against the trusted keys. Only after a signature
// verifies is the payload parsed, so untrusted JSON is never interpreted.
// It returns the statement and the key that verified it.
func (e *Envelope) Verify(trusted []*pqcrypto.PublicKey) (*Statement, *pqcrypto.PublicKey, error) {
	if e.PayloadType != PayloadType {
		return nil, nil, fmt.Errorf("unexpected payload type %q", e.PayloadType)
	}
	msg := PAE(e.PayloadType, e.Payload)
	var verifiedBy *pqcrypto.PublicKey
	for _, s := range e.Signatures {
		for _, k := range trusted {
			// keyid is only a hint; a mismatch skips the expensive check.
			if s.KeyID != "" && s.KeyID != k.KeyID() {
				continue
			}
			if k.Verify(msg, s.Sig) == nil {
				verifiedBy = k
				break
			}
		}
		if verifiedBy != nil {
			break
		}
	}
	if verifiedBy == nil {
		return nil, nil, ErrNoValidSignature
	}
	var st Statement
	if err := json.Unmarshal(e.Payload, &st); err != nil {
		return nil, nil, fmt.Errorf("signed payload is not valid JSON: %w", err)
	}
	if st.Type != StatementType || st.PredicateType != PredicateType {
		return nil, nil, fmt.Errorf("signed payload is not a kachow container signature (%q, %q)", st.Type, st.PredicateType)
	}
	return &st, verifiedBy, nil
}

// Parse decodes a bundle.
func Parse(b []byte) (*Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("not a kachow bundle: %w", err)
	}
	if len(e.Signatures) == 0 {
		return nil, errors.New("bundle has no signatures")
	}
	return &e, nil
}

// Marshal encodes a bundle.
func (e *Envelope) Marshal() ([]byte, error) { return json.MarshalIndent(e, "", "  ") }
