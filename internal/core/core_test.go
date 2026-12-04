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

	"github.com/lmate99/kachow/internal/envelope"
	"github.com/lmate99/kachow/internal/pqcrypto"
	"github.com/lmate99/kachow/internal/tsa/tsatest"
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

			mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{other.Public(), key.Public()}})
			mustVerify(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public()}, Annotations: map[string]string{"env": "prod"}})

			mustFail(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{other.Public()}}, "no signature verified")
			mustFail(t, VerifyOptions{Target: ref, Keys: []*pqcrypto.PublicKey{key.Public()}, Annotations: map[string]string{"env": "dev"}}, "annotation")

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

	if res := sign(t, SignOptions{Target: ref, Key: key, Upload: true, SkipIfSigned: true}); res.Skipped {
		t.Fatal("skipped an unsigned image")
	}

	res := sign(t, SignOptions{Target: ref, Key: key, Upload: true, SkipIfSigned: true})
	if !res.Skipped || !strings.Contains(res.SkipReason, "already signed by") {
		t.Fatalf("not skipped: %+v", res)
	}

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

	im, _ := idx.IndexManifest()
	child := host + "/multi@" + im.Manifests[1].Digest.String()
	v := mustVerify(t, VerifyOptions{Target: child, Keys: []*pqcrypto.PublicKey{key.Public()}, SignaturesFrom: ref})
	if !strings.Contains(v.Signatures[0].MatchedBy, "platform manifest digest") {
		t.Errorf("matched by %q", v.Signatures[0].MatchedBy)
	}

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

	mustVerify(t, VerifyOptions{Target: "docker-archive:" + archive, Keys: keys, SignaturesFrom: ref})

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

				return append(data, '\n')
			}
			return data
		})
		mustFail(t, VerifyOptions{Target: "docker-archive:" + bad, Keys: keys, BundlePaths: []string{bundle}}, "different image")
	})

	t.Run("tampered bundle", func(t *testing.T) {
		b, _ := os.ReadFile(bundle)
		badBundle := filepath.Join(dir, "bad.sig.json")

		s := string(b)
		i := strings.Index(s, `"payload": "`) + len(`"payload": "`) + 10
		flipped := s[:i] + string(s[i]^1) + s[i+1:]
		os.WriteFile(badBundle, []byte(flipped), 0o644)
		mustFail(t, VerifyOptions{Target: "docker-archive:" + archive, Keys: keys, BundlePaths: []string{badBundle}}, "")
	})
}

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

func TestTrustedTimestamp(t *testing.T) {
	srv := tsatest.New(t)
	ref := newRegistry(t, true) + "/app:v1"
	pushImage(t, ref)
	key := newKey(t, "ml-dsa-65+ed25519")
	keys := []*pqcrypto.PublicKey{key.Public()}
	trust := Common{TSARoots: srv.Roots}
	dir := t.TempDir()
	stamped := filepath.Join(dir, "stamped.json")

	res := sign(t, SignOptions{Common: trust, Target: ref, Key: key, BundlePath: stamped, Upload: true, TimestampURL: srv.URL})
	if res.Timestamp == nil || !res.Timestamp.Time.Equal(srv.Now) {
		t.Fatalf("no timestamp in sign result: %+v", res.Timestamp)
	}

	v := mustVerify(t, VerifyOptions{Common: trust, Target: ref, Keys: keys, RequireTimestamp: true})
	if v.Signatures[0].Timestamp == nil || v.Signatures[0].TSA != "Test TSA" {
		t.Fatalf("timestamp not reported: %+v", v.Signatures[0])
	}

	mustFail(t, VerifyOptions{Target: ref, Keys: keys}, "timestamp is invalid")

	plain := filepath.Join(dir, "plain.json")
	sign(t, SignOptions{Target: ref, Key: key, BundlePath: plain, Upload: false})
	mustVerify(t, VerifyOptions{Common: trust, Target: ref, Keys: keys, BundlePaths: []string{plain}})
	mustFail(t, VerifyOptions{Common: trust, Target: ref, Keys: keys, BundlePaths: []string{plain}, RequireTimestamp: true}, "no trusted timestamp")

	a, _ := os.ReadFile(stamped)
	b, _ := os.ReadFile(plain)
	ea, _ := envelope.Parse(a)
	eb, _ := envelope.Parse(b)
	eb.Signatures[0].Timestamp = ea.Signatures[0].Timestamp
	moved, _ := eb.Marshal()
	movedPath := filepath.Join(dir, "moved.json")
	os.WriteFile(movedPath, moved, 0o644)
	mustFail(t, VerifyOptions{Common: trust, Target: ref, Keys: keys, BundlePaths: []string{movedPath}}, "different data")

	_, err := Sign(ctx, SignOptions{Target: ref, Key: key, Upload: true, TimestampURL: "http://127.0.0.1:1/tsr"})
	if err == nil || !strings.Contains(err.Error(), "--timestamp off") {
		t.Fatalf("unreachable timestamp server: got %v", err)
	}
}
