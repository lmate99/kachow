package core

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/lmate99/kachow/internal/pqcrypto"
)

var ctx = context.Background()

func newRegistry(t *testing.T, referrers bool) string {
	t.Helper()
	s := httptest.NewServer(registry.New(
		registry.WithReferrersSupport(referrers),
		registry.Logger(log.New(io.Discard, "", 0)),
	))
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func newKey(t *testing.T, alg string) *pqcrypto.PrivateKey {
	t.Helper()
	a, err := pqcrypto.ParseAlgorithm(alg)
	if err != nil {
		t.Fatal(err)
	}
	k, err := pqcrypto.GenerateKey(a)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pushImage(t *testing.T, ref string) v1.Image {
	t.Helper()
	img, err := random.Image(512, 3)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := name.ParseReference(ref)
	if err := remote.Write(r, img); err != nil {
		t.Fatal(err)
	}
	return img
}

func pushIndex(t *testing.T, ref string) v1.ImageIndex {
	t.Helper()
	idx, err := random.Index(256, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := name.ParseReference(ref)
	if err := remote.WriteIndex(r, idx); err != nil {
		t.Fatal(err)
	}
	return idx
}

func sign(t *testing.T, o SignOptions) *SignResult {
	t.Helper()
	res, err := Sign(ctx, o)
	if err != nil {
		t.Fatalf("sign %s: %v", o.Target, err)
	}
	return res
}

func mustVerify(t *testing.T, o VerifyOptions) *VerifyResult {
	t.Helper()
	res, err := Verify(ctx, o)
	if err != nil {
		t.Fatalf("verify %s: %v", o.Target, err)
	}
	return res
}

func mustFail(t *testing.T, o VerifyOptions, wantSubstr string) {
	t.Helper()
	_, err := Verify(ctx, o)
	if err == nil {
		t.Fatalf("verify %s: succeeded, want failure", o.Target)
	}
	if !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("verify %s: error %q does not mention %q", o.Target, err, wantSubstr)
	}
}

func TestRegistrySignVerify(t *testing.T) {
	for _, referrers := range []bool{true, false} {
		name := map[bool]string{true: "referrers-api", false: "tag-fallback"}[referrers]
		t.Run(name, func(t *testing.T) {
			ref := newRegistry(t, referrers) + "/app:v1"
			pushImage(t, ref)
			key := newKey(t, "ml-dsa-65+ed25519")
			other := newKey(t, "ml-dsa-44")

			res := sign(t, SignOptions{Target: ref, Key: key, Upload: true, Annotations: map[string]string{"env": "prod"}})
			if res.Pushed == "" {
				t.Fatal("signature not attached")
			}

			v := mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public()}})
			if got := v.Signatures[0].Algorithm; got != "ml-dsa-65+ed25519" {
				t.Errorf("algorithm %q", got)
			}
			// Trust list with an extra key still verifies.
			mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{other.Public(), key.Public()}})
			mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public()}, Annotations: map[string]string{"env": "prod"}})

			mustFail(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{other.Public()}}, "no signature verified")
			mustFail(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public()}, Annotations: map[string]string{"env": "dev"}}, "annotation")

			// A different image in the same repo must not verify with this signature.
			ref2 := strings.Replace(ref, ":v1", ":v2", 1)
			pushImage(t, ref2)
			mustFail(t, VerifyOptions{Target: ref2, Keys: []*pqcrypto.PublicKey{key.Public()}}, "no kachow signatures")
		})
	}
}

func TestSkipIfSigned(t *testing.T) {
	ref := newRegistry(t, true) + "/app:v1"
	pushImage(t, ref)
	key := newKey(t, "ml-dsa-65+ed25519")
	other := newKey(t, "ml-dsa-65")

	// Unsigned image: signs normally.
	if res := sign(t, SignOptions{Target: ref, Key: key, Upload: true, SkipIfSigned: true}); res.Skipped {
		t.Fatal("skipped an unsigned image")
	}
	// Second run with the same key: skipped.
	res := sign(t, SignOptions{Target: ref, Key: key, Upload: true, SkipIfSigned: true})
	if !res.Skipped || !strings.Contains(res.SkipReason, "already signed by") {
		t.Fatalf("not skipped: %+v", res)
	}
	// A signature by ANOTHER key must not block signing with this key.
	if res := sign(t, SignOptions{Target: ref, Key: other, Upload: true, SkipIfSigned: true}); res.Skipped {
		t.Fatal("skipped because of a different key's signature")
	}
	v := mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public(), other.Public()}})
	if len(v.Signatures) != 2 {
		t.Fatalf("expected exactly 2 signatures (no duplicates), got %d", len(v.Signatures))
	}
}

func TestSkipIfSignedIgnoresSignatureForOtherImage(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t, "ml-dsa-44+ed25519")
	a, b := filepath.Join(dir, "a.tar"), filepath.Join(dir, "b.tar")
	for _, p := range []string{a, b} {
		img, _ := random.Image(256, 1)
		tag, _ := name.NewTag("local/app:v1")
		if err := tarball.WriteToFile(p, tag, img); err != nil {
			t.Fatal(err)
		}
	}
	bundle := filepath.Join(dir, "sig.json")
	sign(t, SignOptions{Target: "docker-archive:" + a, Key: key, BundlePath: bundle})
	// The bundle file exists but signs image a; signing b must not be skipped.
	if res := sign(t, SignOptions{Target: "docker-archive:" + b, Key: key, BundlePath: bundle, SkipIfSigned: true}); res.Skipped {
		t.Fatal("skipped because a bundle for a different image existed")
	}
}

func TestMultiArchIndex(t *testing.T) {
	host := newRegistry(t, true)
	ref := host + "/multi:v1"
	idx := pushIndex(t, ref)
	key := newKey(t, "ml-dsa-65+slh-dsa-sha2-128f")

	res := sign(t, SignOptions{Target: ref, Key: key, Upload: true})
	if len(res.Images) != 3 {
		t.Fatalf("signed %d images, want 3", len(res.Images))
	}
	mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public()}})

	// A single platform image, addressed by its own digest, verifies against
	// the signature published for the index.
	im, _ := idx.IndexManifest()
	child := host + "/multi@" + im.Manifests[1].Digest.String()
	v := mustVerify(t, VerifyOptions{Target: child, Keys: []*pqcrypto.PublicKey{key.Public()}, SignaturesFrom: ref})
	if !strings.Contains(v.Signatures[0].MatchedBy, "platform manifest digest") {
		t.Errorf("matched by %q", v.Signatures[0].MatchedBy)
	}

	// Offline: the whole index as an OCI layout.
	bundle := filepath.Join(t.TempDir(), "sig.json")
	sign(t, SignOptions{Target: ref, Key: key, BundlePath: bundle})
	dir := filepath.Join(t.TempDir(), "layout")
	p, err := layout.Write(dir, empty.Index)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AppendIndex(idx); err != nil {
		t.Fatal(err)
	}
	mustVerify(t, VerifyOptions{Target: "oci:" + dir, Keys: []*pqcrypto.PublicKey{key.Public()}, BundlePaths: []string{bundle}})
}

// The air-gapped flow from cosign#2985: sign in the registry, move the image
// as a `docker save` archive, verify offline with the bundle file.
func TestOfflineDockerArchive(t *testing.T) {
	ref := newRegistry(t, true) + "/app:v1"
	img := pushImage(t, ref)
	key := newKey(t, "ml-dsa-65+ed25519")
	dir := t.TempDir()
	bundle := filepath.Join(dir, "app.sig.json")
	sign(t, SignOptions{Target: ref, Key: key, Upload: true, BundlePath: bundle})

	archive := filepath.Join(dir, "app.tar")
	tag, _ := name.NewTag("app:v1")
	if err := tarball.WriteToFile(archive, tag, img); err != nil {
		t.Fatal(err)
	}
	keys := []*pqcrypto.PublicKey{key.Public()}

	v := mustVerify(t, VerifyOptions{Target: "docker-archive:" + archive, Keys: keys, BundlePaths: []string{bundle}})
	if !strings.Contains(v.Signatures[0].MatchedBy, "config digest") {
		t.Errorf("matched by %q", v.Signatures[0].MatchedBy)
	}
	// Local image, signatures fetched from the registry.
	mustVerify(t, VerifyOptions{Target: "docker-archive:" + archive, Keys: keys, SignaturesFrom: ref})

	// Local target without any signature source is an error, not a pass.
	mustFail(t, VerifyOptions{Target: "docker-archive:" + archive, Keys: keys}, "needs --bundle")

	t.Run("tampered layer", func(t *testing.T) {
		bad := filepath.Join(dir, "bad-layer.tar")
		rewriteTar(t, archive, bad, func(name string, data []byte) []byte {
			if strings.HasSuffix(name, ".tar.gz") {
				other, _ := random.Layer(256, "")
				rc, _ := other.Compressed()
				b, _ := io.ReadAll(rc)
				return b
			}
			return data
		})
		mustFail(t, VerifyOptions{Target: "docker-archive:" + bad, Keys: keys, BundlePaths: []string{bundle}}, "image was modified")
	})

	t.Run("tampered config", func(t *testing.T) {
		bad := filepath.Join(dir, "bad-config.tar")
		rewriteTar(t, archive, bad, func(name string, data []byte) []byte {
			if strings.HasPrefix(name, "sha256:") {
				// Still valid JSON with the same diff_ids, but different bytes.
				return append(data, '\n')
			}
			return data
		})
		mustFail(t, VerifyOptions{Target: "docker-archive:" + bad, Keys: keys, BundlePaths: []string{bundle}}, "different image")
	})

	t.Run("tampered bundle", func(t *testing.T) {
		b, _ := os.ReadFile(bundle)
		badBundle := filepath.Join(dir, "bad.sig.json")
		// Flip one character in the base64 payload.
		s := string(b)
		i := strings.Index(s, `"payload": "`) + len(`"payload": "`) + 10
		flipped := s[:i] + string(s[i]^1) + s[i+1:]
		os.WriteFile(badBundle, []byte(flipped), 0o644)
		mustFail(t, VerifyOptions{Target: "docker-archive:" + archive, Keys: keys, BundlePaths: []string{badBundle}}, "")
	})
}

// Sign a local image with no registry at all (air-gapped build machine).
func TestSignLocalOnly(t *testing.T) {
	dir := t.TempDir()
	img, _ := random.Image(256, 2)
	archive := filepath.Join(dir, "app.tar")
	tag, _ := name.NewTag("app:v1")
	if err := tarball.WriteToFile(archive, tag, img); err != nil {
		t.Fatal(err)
	}
	key := newKey(t, "slh-dsa-shake-128f")

	if _, err := Sign(ctx, SignOptions{Target: "docker-archive:" + archive, Key: key}); err == nil {
		t.Fatal("local sign without --bundle should fail")
	}
	bundle := filepath.Join(dir, "sig.json")
	sign(t, SignOptions{Target: "docker-archive:" + archive, Key: key, BundlePath: bundle})

	// The same image exported as an OCI layout verifies with the same bundle.
	lay := filepath.Join(dir, "layout")
	p, _ := layout.Write(lay, empty.Index)
	if err := p.AppendImage(img); err != nil {
		t.Fatal(err)
	}
	mustVerify(t, VerifyOptions{Target: "oci:" + lay, Keys: []*pqcrypto.PublicKey{key.Public()}, BundlePaths: []string{bundle}})
}

func TestVerifyErrorsAreWrapped(t *testing.T) {
	ref := newRegistry(t, true) + "/app:v1"
	pushImage(t, ref)
	_, err := Verify(ctx, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{newKey(t, "ml-dsa-44").Public()}})
	if !errors.Is(err, ErrNotVerified) {
		t.Fatalf("got %v, want ErrNotVerified", err)
	}
}

func rewriteTar(t *testing.T, src, dst string, f func(name string, data []byte) []byte) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	tr, tw := tar.NewReader(in), tar.NewWriter(out)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		data = f(h.Name, data)
		h.Size = int64(len(data))
		tw.WriteHeader(h)
		tw.Write(data)
	}
	tw.Close()
}
