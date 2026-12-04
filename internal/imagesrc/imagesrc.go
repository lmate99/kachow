// Package imagesrc resolves image targets from a registry or from offline
// sources (docker/podman archives, OCI layouts, and local docker/podman caches).
//
// Target syntax (transport prefixes follow skopeo/podman conventions):
//
//	registry.example.com/app:1.0      registry (default; docker:// prefix optional)
//	docker-archive:/path/image.tar    output of `docker save` / `podman save`
//	oci:/path/layout[@sha256:...]     OCI image layout directory
//	docker-daemon:app:1.0             image in the local Docker cache
//	podman:app:1.0                    image in the local Podman cache
package imagesrc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// Kind is the transport of a target.
type Kind string

const (
	Registry      Kind = "registry"
	DockerArchive Kind = "docker-archive"
	OCILayout     Kind = "oci"
	DockerDaemon  Kind = "docker-daemon"
	Podman        Kind = "podman"
)

// Target is a parsed image target.
type Target struct {
	Kind   Kind
	Raw    string         // as given by the user, without the prefix
	Ref    name.Reference // Registry, DockerDaemon, Podman
	Path   string         // DockerArchive, OCILayout
	Digest string         // OCILayout optional @digest selector
}

// IsLocal reports whether the image content is available locally (offline).
func (t *Target) IsLocal() bool { return t.Kind != Registry }

func (t *Target) String() string {
	if t.Kind == Registry {
		return t.Ref.String()
	}
	return string(t.Kind) + ":" + t.Raw
}

// Parse parses a target string.
func Parse(s string, opts ...name.Option) (*Target, error) {
	kind, rest := Registry, strings.TrimPrefix(s, "docker://")
	for _, k := range []Kind{DockerArchive, OCILayout, DockerDaemon, Podman} {
		if p := string(k) + ":"; strings.HasPrefix(s, p) {
			kind, rest = k, strings.TrimPrefix(s, p)
			break
		}
	}
	if rest == "" {
		return nil, fmt.Errorf("empty image reference in %q", s)
	}
	t := &Target{Kind: kind, Raw: rest}
	switch kind {
	case Registry, DockerDaemon, Podman:
		// A leading '-' would be read as a flag by the docker/podman CLI.
		if strings.HasPrefix(rest, "-") {
			return nil, fmt.Errorf("invalid image reference %q", rest)
		}
		ref, err := name.ParseReference(rest, opts...)
		if err != nil {
			return nil, err
		}
		t.Ref = ref
	case OCILayout:
		if i := strings.LastIndex(rest, "@sha256:"); i >= 0 {
			t.Path, t.Digest = rest[:i], rest[i+1:]
		} else {
			t.Path = rest
		}
	case DockerArchive:
		t.Path = rest
	}
	return t, nil
}

// Image is one platform image with its identifying digests.
type Image struct {
	Img            v1.Image
	Platform       string
	ManifestDigest string
	ConfigDigest   string
}

// Local is the result of loading a local target.
type Local struct {
	// SubjectDigest is the digest of the top-level manifest or index. For
	// docker-archive / daemon sources it is computed locally and is not the
	// registry digest, which is why verification binds to config digests.
	SubjectDigest string
	Images        []Image
	cleanup       func()
}

// Close releases temporary files.
func (l *Local) Close() {
	if l.cleanup != nil {
		l.cleanup()
	}
}

// LoadLocal loads a local target and verifies that its content is intact:
// the config digest is recomputed from the raw bytes and every layer is
// decompressed and hashed against the diff_ids recorded in the config. This
// is what makes it safe to bind a signature to the config digest.
func LoadLocal(ctx context.Context, t *Target) (*Local, error) {
	l := &Local{}
	var imgs []v1.Image
	switch t.Kind {
	case DockerArchive:
		img, err := tarball.ImageFromPath(t.Path, nil)
		if err != nil {
			return nil, fmt.Errorf("read docker archive %s: %w", t.Path, err)
		}
		imgs = []v1.Image{img}
	case DockerDaemon, Podman:
		path, cleanup, err := saveFromEngine(ctx, string(t.Kind), t.Raw)
		if err != nil {
			return nil, err
		}
		l.cleanup = cleanup
		img, err := tarball.ImageFromPath(path, nil)
		if err != nil {
			l.Close()
			return nil, fmt.Errorf("read image saved from %s: %w", t.Kind, err)
		}
		imgs = []v1.Image{img}
	case OCILayout:
		var err error
		imgs, l.SubjectDigest, err = loadLayout(t)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%s is not a local target", t)
	}

	for _, img := range imgs {
		im, err := inspect(img)
		if err != nil {
			l.Close()
			return nil, err
		}
		l.Images = append(l.Images, im)
	}
	if l.SubjectDigest == "" {
		l.SubjectDigest = l.Images[0].ManifestDigest
	}
	return l, nil
}

// saveFromEngine exports an image from the local docker/podman cache using the
// engine's own CLI (`<engine> image save`), so no daemon API client or socket
// configuration is needed and podman works rootless.
func saveFromEngine(ctx context.Context, engine, ref string) (string, func(), error) {
	bin := "docker"
	if engine == string(Podman) {
		bin = "podman"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return "", nil, fmt.Errorf("%s CLI not found in PATH", bin)
	}
	dir, err := os.MkdirTemp("", "kachow-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.RemoveAll(dir) }
	out := filepath.Join(dir, "image.tar")
	args := []string{"image", "save", "-o", out}
	if bin == "podman" {
		args = append(args, "--format", "docker-archive")
	}
	args = append(args, ref)
	cmd := exec.CommandContext(ctx, bin, args...)
	if msg, err := cmd.CombinedOutput(); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("%s image save %s: %v: %s", bin, ref, err, strings.TrimSpace(string(msg)))
	}
	return out, cleanup, nil
}

func loadLayout(t *Target) ([]v1.Image, string, error) {
	p, err := layout.FromPath(t.Path)
	if err != nil {
		return nil, "", fmt.Errorf("read OCI layout %s: %w", t.Path, err)
	}
	root, err := p.ImageIndex()
	if err != nil {
		return nil, "", err
	}
	im, err := root.IndexManifest()
	if err != nil {
		return nil, "", err
	}
	var desc *v1.Descriptor
	switch {
	case t.Digest != "":
		for i := range im.Manifests {
			if im.Manifests[i].Digest.String() == t.Digest {
				desc = &im.Manifests[i]
			}
		}
		if desc == nil {
			return nil, "", fmt.Errorf("%s not found in OCI layout %s", t.Digest, t.Path)
		}
	case len(im.Manifests) == 1:
		desc = &im.Manifests[0]
	default:
		var ds []string
		for _, m := range im.Manifests {
			ds = append(ds, m.Digest.String())
		}
		return nil, "", fmt.Errorf("OCI layout %s holds %d manifests; select one with oci:%s@<digest>: %s",
			t.Path, len(im.Manifests), t.Path, strings.Join(ds, ", "))
	}

	if desc.MediaType.IsIndex() {
		idx, err := root.ImageIndex(desc.Digest)
		if err != nil {
			return nil, "", err
		}
		children, err := idx.IndexManifest()
		if err != nil {
			return nil, "", err
		}
		var imgs []v1.Image
		for _, c := range children.Manifests {
			if !c.MediaType.IsImage() {
				continue // nested indexes are not supported in this sketch
			}
			img, err := idx.Image(c.Digest)
			if err != nil {
				return nil, "", err
			}
			imgs = append(imgs, img)
		}
		if len(imgs) == 0 {
			return nil, "", errors.New("index contains no images")
		}
		return imgs, desc.Digest.String(), nil
	}
	img, err := root.Image(desc.Digest)
	if err != nil {
		return nil, "", err
	}
	return []v1.Image{img}, desc.Digest.String(), nil
}

// inspect computes an image's digests and verifies its content.
func inspect(img v1.Image) (Image, error) {
	rawCfg, err := img.RawConfigFile()
	if err != nil {
		return Image{}, fmt.Errorf("read image config: %w", err)
	}
	sum := sha256.Sum256(rawCfg)
	cfgDigest := "sha256:" + hex.EncodeToString(sum[:])
	cfg, err := img.ConfigFile()
	if err != nil {
		return Image{}, fmt.Errorf("parse image config: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return Image{}, err
	}
	if len(layers) != len(cfg.RootFS.DiffIDs) {
		return Image{}, fmt.Errorf("image has %d layers but its config lists %d diff_ids", len(layers), len(cfg.RootFS.DiffIDs))
	}
	for i, layer := range layers {
		if err := checkLayer(layer, cfg.RootFS.DiffIDs[i]); err != nil {
			return Image{}, fmt.Errorf("layer %d: %w", i, err)
		}
	}
	md, err := img.Digest()
	if err != nil {
		return Image{}, err
	}
	return Image{
		Img:            img,
		Platform:       platformOf(cfg),
		ManifestDigest: md.String(),
		ConfigDigest:   cfgDigest,
	}, nil
}

// checkLayer hashes the uncompressed layer content and compares it with the
// diff_id from the config, independently of what the archive claims.
func checkLayer(layer v1.Layer, want v1.Hash) error {
	if want.Algorithm != "sha256" {
		return fmt.Errorf("unsupported diff_id algorithm %q", want.Algorithm)
	}
	rc, err := layer.Uncompressed()
	if err != nil {
		return err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		return fmt.Errorf("read content: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want.Hex {
		return fmt.Errorf("content does not match config diff_id (got sha256:%s, want %s): image was modified", got, want)
	}
	return nil
}

func platformOf(cfg *v1.ConfigFile) string {
	if cfg.OS == "" {
		return ""
	}
	p := cfg.OS + "/" + cfg.Architecture
	if cfg.Variant != "" {
		p += "/" + cfg.Variant
	}
	return p
}

// Remote is a resolved registry target.
type Remote struct {
	Ref        name.Digest
	Descriptor v1.Descriptor // of the manifest or index (used as signature subject)
	Images     []Image       // Img is nil; digests only
}

// ResolveRemote resolves a registry reference to a digest and lists the images
// it covers (one per platform for an index). Only manifests are fetched, except
// for a single image, whose small config blob is read to learn its platform.
func ResolveRemote(ref name.Reference, opts ...remote.Option) (*Remote, error) {
	desc, err := remote.Get(ref, opts...)
	if err != nil {
		return nil, err
	}
	r := &Remote{Ref: ref.Context().Digest(desc.Digest.String()), Descriptor: desc.Descriptor}
	switch {
	case desc.MediaType.IsIndex():
		idx, err := desc.ImageIndex()
		if err != nil {
			return nil, err
		}
		im, err := idx.IndexManifest()
		if err != nil {
			return nil, err
		}
		for _, c := range im.Manifests {
			if !c.MediaType.IsImage() {
				continue
			}
			img, err := idx.Image(c.Digest)
			if err != nil {
				return nil, err
			}
			cfg, err := img.ConfigName()
			if err != nil {
				return nil, err
			}
			platform := ""
			if c.Platform != nil {
				platform = c.Platform.String()
			}
			r.Images = append(r.Images, Image{Platform: platform, ManifestDigest: c.Digest.String(), ConfigDigest: cfg.String()})
		}
	case desc.MediaType.IsImage():
		img, err := desc.Image()
		if err != nil {
			return nil, err
		}
		cfgName, err := img.ConfigName()
		if err != nil {
			return nil, err
		}
		cfg, err := img.ConfigFile()
		if err != nil {
			return nil, err
		}
		r.Images = []Image{{Platform: platformOf(cfg), ManifestDigest: desc.Digest.String(), ConfigDigest: cfgName.String()}}
	default:
		return nil, fmt.Errorf("%s is a %s, not a container image", ref, desc.MediaType)
	}
	return r, nil
}
