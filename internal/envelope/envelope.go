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
	BundleMediaType = "application/vnd.kachow.bundle.v1+json"

	PayloadType = "application/vnd.in-toto+json"

	StatementType = "https://in-toto.io/Statement/v1"

	PredicateType = "urn:kachow:container-signature:v1"
)

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID     string `json:"keyid"`
	Algorithm string `json:"algorithm,omitempty"`
	Sig       []byte `json:"sig"`
	Timestamp []byte `json:"rfc3161Timestamp,omitempty"`
}

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Predicate struct {
	Images []ImageRef `json:"images"`

	Annotations map[string]string `json:"annotations,omitempty"`

	SignedAt time.Time `json:"signedAt"`
}

type ImageRef struct {
	Platform       string `json:"platform,omitempty"`
	ManifestDigest string `json:"manifestDigest"`
	ConfigDigest   string `json:"configDigest"`
}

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

var ErrNoValidSignature = errors.New("no signature verified with the trusted key(s)")

func (e *Envelope) Verify(trusted []*pqcrypto.PublicKey) (*Statement, *pqcrypto.PublicKey, *Signature, error) {
	if e.PayloadType != PayloadType {
		return nil, nil, nil, fmt.Errorf("unexpected payload type %q", e.PayloadType)
	}
	msg := PAE(e.PayloadType, e.Payload)
	var verifiedBy *pqcrypto.PublicKey
	var verifiedSig *Signature
	for i := range e.Signatures {
		s := &e.Signatures[i]
		for _, k := range trusted {
			if s.KeyID != "" && s.KeyID != k.KeyID() {
				continue
			}
			if k.Verify(msg, s.Sig) == nil {
				verifiedBy, verifiedSig = k, s
				break
			}
		}
		if verifiedBy != nil {
			break
		}
	}
	if verifiedBy == nil {
		return nil, nil, nil, ErrNoValidSignature
	}
	var st Statement
	if err := json.Unmarshal(e.Payload, &st); err != nil {
		return nil, nil, nil, fmt.Errorf("signed payload is not valid JSON: %w", err)
	}
	if st.Type != StatementType || st.PredicateType != PredicateType {
		return nil, nil, nil, fmt.Errorf("signed payload is not a kachow container signature (%q, %q)", st.Type, st.PredicateType)
	}
	return &st, verifiedBy, verifiedSig, nil
}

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

func (e *Envelope) Marshal() ([]byte, error) { return json.MarshalIndent(e, "", "  ") }
