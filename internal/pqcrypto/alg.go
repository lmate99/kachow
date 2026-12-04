// Package pqcrypto implements the signature algorithms kachow supports and the
// composite ("hybrid") construction that combines several of them.
//
// Every key in kachow is a composite of one or more components. A plain
// ML-DSA-65 key is simply a composite with one component. A composite
// signature is valid only if EVERY component signature is valid (logical AND),
// so an attacker has to break all of the underlying hardness assumptions.
//
// Implementations come only from:
//   - Go standard library: crypto/mldsa (FIPS 204), crypto/ed25519 (RFC 8032)
//   - Cloudflare CIRCL: sign/slhdsa (FIPS 205), pure Go
package pqcrypto

import (
	"fmt"
	"sort"
	"strings"
)

// component is one signature algorithm inside a composite key.
type component interface {
	// Name is the canonical algorithm name, e.g. "ml-dsa-65".
	Name() string
	// Family groups algorithms by hardness assumption, used to reject
	// composites that combine two parameter sets of the same family.
	Family() string
	// PQ reports whether the algorithm is believed quantum resistant.
	PQ() bool
	PublicKeySize() int
	SignatureSize() int

	generate() (priv, pub []byte, err error)
	publicFromPrivate(priv []byte) ([]byte, error)
	sign(priv, msg []byte) ([]byte, error)
	verify(pub, msg, sig []byte) bool
}

var registry = map[string]component{}

func register(c component) { registry[c.Name()] = c }

// AlgorithmInfo describes an algorithm for display.
type AlgorithmInfo struct {
	Name          string
	Family        string
	PQ            bool
	PublicKeySize int
	SignatureSize int
}

// Components lists every single-component algorithm.
func Components() []AlgorithmInfo {
	out := make([]AlgorithmInfo, 0, len(registry))
	for _, c := range registry {
		out = append(out, AlgorithmInfo{c.Name(), c.Family(), c.PQ(), c.PublicKeySize(), c.SignatureSize()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// DefaultAlgorithm is a hybrid of a lattice scheme and a classical scheme:
// it stays secure as long as either ML-DSA or Ed25519 is unbroken.
const DefaultAlgorithm = "ml-dsa-65+ed25519"

// Recommended composites shown by `kachow algorithms`.
var Recommended = []struct{ Name, Why string }{
	{"ml-dsa-65+ed25519", "default: lattice + classical hybrid, ~3.4 KB signatures"},
	{"ml-dsa-65+slh-dsa-sha2-128s", "two independent PQ families (lattice + hash), survives a lattice break even with a quantum computer"},
	{"ml-dsa-87+slh-dsa-sha2-256s+ed25519", "maximum assurance: three families, ~34 KB signatures"},
	{"slh-dsa-sha2-128s", "hash-based only: most conservative assumptions, slow signing"},
}

// Algorithm is a parsed composite algorithm name such as "ml-dsa-65+ed25519".
type Algorithm struct {
	name  string
	parts []component
}

// ParseAlgorithm parses and validates a composite algorithm name.
func ParseAlgorithm(name string) (*Algorithm, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return nil, fmt.Errorf("empty algorithm name")
	}
	var parts []component
	families := map[string]bool{}
	for _, p := range strings.Split(name, "+") {
		c, ok := registry[p]
		if !ok {
			return nil, fmt.Errorf("unknown algorithm %q (run `kachow algorithms`)", p)
		}
		if families[c.Family()] {
			return nil, fmt.Errorf("algorithm %q combines two %s schemes; a composite should mix different families", name, c.Family())
		}
		families[c.Family()] = true
		parts = append(parts, c)
	}
	alg := &Algorithm{name: name, parts: parts}
	if !alg.PQ() {
		return nil, fmt.Errorf("algorithm %q has no post-quantum component", name)
	}
	return alg, nil
}

// Name returns the canonical composite name.
func (a *Algorithm) Name() string { return a.name }

// PQ reports whether at least one component is post-quantum.
func (a *Algorithm) PQ() bool {
	for _, c := range a.parts {
		if c.PQ() {
			return true
		}
	}
	return false
}

// SignatureSize is the encoded composite signature size in bytes.
func (a *Algorithm) SignatureSize() int {
	n := 0
	for _, c := range a.parts {
		n += 4 + c.SignatureSize()
	}
	return n
}
