package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/lmate99/kachow/internal/attach"
	"github.com/lmate99/kachow/internal/envelope"
	"github.com/lmate99/kachow/internal/imagesrc"
	"github.com/lmate99/kachow/internal/pqcrypto"
	"github.com/lmate99/kachow/internal/tsa"
)

type Common struct {
	NameOpts   []name.Option
	RemoteOpts []remote.Option
	Log        io.Writer
	TSARoots   *x509.CertPool
}

func (c *Common) logf(format string, a ...any) {
	if c.Log != nil {
		fmt.Fprintf(c.Log, format+"\n", a...)
	}
}

type identity struct {
	target        *imagesrc.Target
	subjectName   string
	subjectDigest string
	images        []imagesrc.Image
	remote        *imagesrc.Remote
}

func resolve(ctx context.Context, c *Common, targetStr string) (*identity, func(), error) {
	t, err := imagesrc.Parse(targetStr, c.NameOpts...)
	if err != nil {
		return nil, nil, err
	}
	if !t.IsLocal() {
		r, err := imagesrc.ResolveRemote(t.Ref, c.RemoteOpts...)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve %s: %w", t.Ref, err)
		}
		return &identity{
			target:        t,
			subjectName:   t.Ref.Context().Name(),
			subjectDigest: r.Descriptor.Digest.String(),
			images:        r.Images,
			remote:        r,
		}, func() {}, nil
	}
	c.logf("Loading %s and verifying layer content against its config...", t)
	l, err := imagesrc.LoadLocal(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	return &identity{
		target:        t,
		subjectName:   t.Raw,
		subjectDigest: l.SubjectDigest,
		images:        l.Images,
	}, l.Close, nil
}

func (id *identity) binds(st *envelope.Statement) (string, bool) {
	if !id.target.IsLocal() {
		for _, s := range st.Subject {
			if s.Digest["sha256"] != "" && "sha256:"+s.Digest["sha256"] == id.subjectDigest {
				return "manifest digest " + id.subjectDigest, true
			}
		}
		for _, im := range st.Predicate.Images {
			if im.ManifestDigest == id.subjectDigest {
				return "platform manifest digest " + id.subjectDigest, true
			}
		}
		return "", false
	}
	if len(id.images) == 0 {
		return "", false
	}
	signed := map[string]bool{}
	for _, im := range st.Predicate.Images {
		signed[im.ConfigDigest] = true
	}
	var got []string
	for _, im := range id.images {
		if !signed[im.ConfigDigest] {
			return "", false
		}
		got = append(got, im.ConfigDigest)
	}
	return "config digest (image ID) " + strings.Join(got, ", "), true
}

type SignOptions struct {
	Common
	Target       string
	Key          *pqcrypto.PrivateKey
	BundlePath   string
	Upload       bool
	SkipIfSigned bool
	Annotations  map[string]string
	TimestampURL string
}

type SignResult struct {
	Skipped    bool
	SkipReason string
	Subject    string
	Images     []imagesrc.Image
	KeyID      string
	Algorithm  string
	BundlePath string
	Pushed     string
	Timestamp  *tsa.Result
}

func Sign(ctx context.Context, o SignOptions) (*SignResult, error) {
	t, err := imagesrc.Parse(o.Target, o.NameOpts...)
	if err != nil {
		return nil, err
	}
	if t.IsLocal() && o.BundlePath == "" {
		return nil, errors.New("signing a local image requires --bundle: there is no registry to attach the signature to")
	}
	if !o.Upload && o.BundlePath == "" {
		return nil, errors.New("nothing to do: --no-upload without --bundle")
	}

	id, closeFn, err := resolve(ctx, &o.Common, o.Target)
	if err != nil {
		return nil, err
	}
	defer closeFn()

	res := &SignResult{
		Subject:   id.subjectName + "@" + id.subjectDigest,
		Images:    id.images,
		KeyID:     o.Key.Public().KeyID(),
		Algorithm: o.Key.Algorithm().Name(),
	}

	if o.SkipIfSigned {
		existing, err := gatherForSkip(id, o)
		if err != nil {
			return nil, err
		}
		trusted := []*pqcrypto.PublicKey{o.Key.Public()}
		for _, b := range existing {
			if v, _ := checkBundle(b, id, trusted, policy{roots: o.TSARoots}); v != nil {
				res.Skipped = true
				res.SkipReason = fmt.Sprintf("already signed by %s (%s)", res.KeyID, b.Source)
				return res, nil
			}
		}
	}

	st := &envelope.Statement{
		Type: envelope.StatementType,
		Subject: []envelope.Subject{{
			Name:   id.subjectName,
			Digest: map[string]string{"sha256": strings.TrimPrefix(id.subjectDigest, "sha256:")},
		}},
		PredicateType: envelope.PredicateType,
		Predicate: envelope.Predicate{
			Annotations: o.Annotations,
			SignedAt:    time.Now().UTC().Truncate(time.Second),
		},
	}
	for _, im := range id.images {
		st.Predicate.Images = append(st.Predicate.Images, envelope.ImageRef{
			Platform: im.Platform, ManifestDigest: im.ManifestDigest, ConfigDigest: im.ConfigDigest,
		})
	}
	env, err := envelope.Sign(st, o.Key)
	if err != nil {
		return nil, err
	}
	if o.TimestampURL != "" {
		o.logf("Requesting trusted timestamp from %s...", o.TimestampURL)
		token, ts, err := tsa.Request(ctx, o.TimestampURL, env.Signatures[0].Sig, o.TSARoots)
		if err != nil {
			return nil, fmt.Errorf("timestamp from %s failed: %w (use --timestamp off to sign without one, e.g. offline)", o.TimestampURL, err)
		}
		env.Signatures[0].Timestamp = token
		res.Timestamp = ts
	}
	bundle, err := env.Marshal()
	if err != nil {
		return nil, err
	}
	if o.BundlePath != "" {
		if err := os.WriteFile(o.BundlePath, bundle, 0o644); err != nil {
			return nil, err
		}
		res.BundlePath = o.BundlePath
	}
	if o.Upload && id.remote != nil {
		d, err := attach.Push(id.remote.Ref, id.remote.Descriptor, bundle, o.RemoteOpts...)
		if err != nil {
			return nil, err
		}
		res.Pushed = d.String()
	}
	return res, nil
}

func gatherForSkip(id *identity, o SignOptions) ([]sourcedBundle, error) {
	var out []sourcedBundle
	if o.BundlePath != "" {
		if b, err := os.ReadFile(o.BundlePath); err == nil {
			out = append(out, sourcedBundle{Source: o.BundlePath, Data: b})
		}
	}
	if id.remote != nil {
		found, err := attach.List(id.remote.Ref, o.RemoteOpts...)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			out = append(out, sourcedBundle{Source: f.Source, Data: f.Bundle})
		}
	}
	return out, nil
}

type VerifyOptions struct {
	Common
	Target           string
	Keys             []*pqcrypto.PublicKey
	BundlePaths      []string
	SignaturesFrom   string
	Annotations      map[string]string
	RequireTimestamp bool
}

type Verified struct {
	Source      string            `json:"source"`
	KeyID       string            `json:"keyId"`
	Algorithm   string            `json:"algorithm"`
	MatchedBy   string            `json:"matchedBy"`
	SignedName  string            `json:"signedName"`
	SignedAt    time.Time         `json:"signedAt"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Timestamp   *time.Time        `json:"timestamp,omitempty"`
	TSA         string            `json:"timestampAuthority,omitempty"`
}

type VerifyResult struct {
	Target     string           `json:"target"`
	Images     []imagesrc.Image `json:"-"`
	Signatures []Verified       `json:"signatures"`
}

var ErrNotVerified = errors.New("verification failed")

func Verify(ctx context.Context, o VerifyOptions) (*VerifyResult, error) {
	if len(o.Keys) == 0 {
		return nil, errors.New("at least one --key is required")
	}
	t, err := imagesrc.Parse(o.Target, o.NameOpts...)
	if err != nil {
		return nil, err
	}
	if t.IsLocal() && len(o.BundlePaths) == 0 && o.SignaturesFrom == "" {
		return nil, errors.New("a local image needs --bundle FILE (offline) or --signatures-from REGISTRY_REF")
	}

	id, closeFn, err := resolve(ctx, &o.Common, o.Target)
	if err != nil {
		return nil, err
	}
	defer closeFn()

	bundles, err := gatherForVerify(id, o)
	if err != nil {
		return nil, err
	}
	if len(bundles) == 0 {
		return nil, fmt.Errorf("%w: no kachow signatures found for %s", ErrNotVerified, id.target)
	}

	res := &VerifyResult{Target: id.target.String(), Images: id.images}
	var reasons []string
	for _, b := range bundles {
		v, err := checkBundle(b, id, o.Keys, policy{annotations: o.Annotations, requireTimestamp: o.RequireTimestamp, roots: o.TSARoots})
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", b.Source, err))
			continue
		}
		res.Signatures = append(res.Signatures, *v)
	}
	if len(res.Signatures) == 0 {
		return nil, fmt.Errorf("%w for %s:\n  %s", ErrNotVerified, id.target, strings.Join(reasons, "\n  "))
	}
	return res, nil
}

type sourcedBundle struct {
	Source string
	Data   []byte
}

func gatherForVerify(id *identity, o VerifyOptions) ([]sourcedBundle, error) {
	var out []sourcedBundle
	for _, p := range o.BundlePaths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, sourcedBundle{Source: p, Data: b})
	}
	var from *name.Digest
	switch {
	case o.SignaturesFrom != "":
		ref, err := name.ParseReference(o.SignaturesFrom, o.NameOpts...)
		if err != nil {
			return nil, err
		}
		desc, err := remote.Head(ref, o.RemoteOpts...)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", ref, err)
		}
		d := ref.Context().Digest(desc.Digest.String())
		from = &d
	case id.remote != nil && len(o.BundlePaths) == 0:
		from = &id.remote.Ref
	}
	if from != nil {
		found, err := attach.List(*from, o.RemoteOpts...)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			out = append(out, sourcedBundle{Source: f.Source, Data: f.Bundle})
		}
	}
	return out, nil
}

type policy struct {
	annotations      map[string]string
	requireTimestamp bool
	roots            *x509.CertPool
}

func checkBundle(b sourcedBundle, id *identity, keys []*pqcrypto.PublicKey, p policy) (*Verified, error) {
	env, err := envelope.Parse(b.Data)
	if err != nil {
		return nil, err
	}
	st, key, sig, err := env.Verify(keys)
	if err != nil {
		return nil, err
	}
	var ts *tsa.Result
	if len(sig.Timestamp) > 0 {
		if ts, err = tsa.Verify(sig.Timestamp, sig.Sig, p.roots); err != nil {
			return nil, fmt.Errorf("valid signature, but its timestamp is invalid: %w", err)
		}
	} else if p.requireTimestamp {
		return nil, errors.New("valid signature, but it has no trusted timestamp (--require-timestamp)")
	}
	how, ok := id.binds(st)
	if !ok {
		var signed []string
		for _, im := range st.Predicate.Images {
			signed = append(signed, im.ConfigDigest)
		}
		return nil, fmt.Errorf("valid signature, but for a different image (signed configs: %s)", strings.Join(signed, ", "))
	}
	for k, v := range p.annotations {
		if got, ok := st.Predicate.Annotations[k]; !ok || got != v {
			return nil, fmt.Errorf("valid signature, but annotation %s=%q is missing", k, v)
		}
	}
	signedName := ""
	if len(st.Subject) > 0 {
		signedName = st.Subject[0].Name
	}
	v := &Verified{
		Source:      b.Source,
		KeyID:       key.KeyID(),
		Algorithm:   key.Algorithm().Name(),
		MatchedBy:   how,
		SignedName:  signedName,
		SignedAt:    st.Predicate.SignedAt,
		Annotations: st.Predicate.Annotations,
	}
	if ts != nil {
		v.Timestamp, v.TSA = &ts.Time, ts.Authority
	}
	return v, nil
}
