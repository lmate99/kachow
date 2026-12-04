package pqcrypto

import (
	"fmt"
	"sort"
	"strings"
)

type component interface {
	Name() string

	Family() string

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

type AlgorithmInfo struct {
	Name          string
	Family        string
	PQ            bool
	PublicKeySize int
	SignatureSize int
}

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

const DefaultAlgorithm = "ml-dsa-65+ed25519"

var Recommended = []struct{ Name, Why string }{
	{"ml-dsa-65+ed25519", "default: lattice + classical hybrid, ~3.4 KB signatures"},
	{"ml-dsa-65+slh-dsa-sha2-128s", "two independent PQ families (lattice + hash), survives a lattice break even with a quantum computer"},
	{"ml-dsa-87+slh-dsa-sha2-256s+ed25519", "maximum assurance: three families, ~34 KB signatures"},
	{"slh-dsa-sha2-128s", "hash-based only: most conservative assumptions, slow signing"},
}

type Algorithm struct {
	name  string
	parts []component
}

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

func (a *Algorithm) Name() string { return a.name }

func (a *Algorithm) PQ() bool {
	for _, c := range a.parts {
		if c.PQ() {
			return true
		}
	}
	return false
}

func (a *Algorithm) SignatureSize() int {
	n := 0
	for _, c := range a.parts {
		n += 4 + c.SignatureSize()
	}
	return n
}
