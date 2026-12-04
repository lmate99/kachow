package attach

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/lmate99/kachow/internal/envelope"
)

const (
	emptyMediaType = "application/vnd.oci.empty.v1+json"

	maxBundleSize = 1 << 20
	maxReferrers  = 64
)

type rawManifest struct {
	raw []byte
	mt  types.MediaType
}

func (m rawManifest) RawManifest() ([]byte, error)        { return m.raw, nil }
func (m rawManifest) MediaType() (types.MediaType, error) { return m.mt, nil }

func Push(subject name.Digest, subjectDesc v1.Descriptor, bundle []byte, opts ...remote.Option) (name.Digest, error) {
	repo := subject.Context()
	cfg := static.NewLayer([]byte("{}"), emptyMediaType)
	blob := static.NewLayer(bundle, envelope.BundleMediaType)
	for _, l := range []v1.Layer{cfg, blob} {
		if err := remote.WriteLayer(repo, l, opts...); err != nil {
			return name.Digest{}, fmt.Errorf("upload blob: %w", err)
		}
	}
	cfgDesc, err := descriptorOf(cfg)
	if err != nil {
		return name.Digest{}, err
	}
	blobDesc, err := descriptorOf(blob)
	if err != nil {
		return name.Digest{}, err
	}
	sub := v1.Descriptor{MediaType: subjectDesc.MediaType, Digest: subjectDesc.Digest, Size: subjectDesc.Size}
	m := v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		ArtifactType:  envelope.BundleMediaType,
		Config:        cfgDesc,
		Layers:        []v1.Descriptor{blobDesc},
		Subject:       &sub,
		Annotations: map[string]string{
			"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return name.Digest{}, err
	}
	h, _, err := v1.SHA256(bytes.NewReader(raw))
	if err != nil {
		return name.Digest{}, err
	}
	dst := repo.Digest(h.String())
	if err := remote.Put(dst, rawManifest{raw, types.OCIManifestSchema1}, opts...); err != nil {
		return name.Digest{}, fmt.Errorf("upload signature manifest: %w", err)
	}
	return dst, nil
}

func descriptorOf(l v1.Layer) (v1.Descriptor, error) {
	d, err := l.Digest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	sz, err := l.Size()
	if err != nil {
		return v1.Descriptor{}, err
	}
	mt, err := l.MediaType()
	if err != nil {
		return v1.Descriptor{}, err
	}
	return v1.Descriptor{MediaType: mt, Digest: d, Size: sz}, nil
}

type Found struct {
	Source string
	Bundle []byte
}

func List(subject name.Digest, opts ...remote.Option) ([]Found, error) {

	idx, err := remote.Referrers(subject, opts...)
	if err != nil {
		return nil, fmt.Errorf("list referrers of %s: %w", subject, err)
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	var out []Found
	checked := 0
	for _, d := range im.Manifests {
		switch d.ArtifactType {
		case envelope.BundleMediaType, emptyMediaType, "":
		default:
			continue
		}
		if checked++; checked > maxReferrers {
			break
		}
		ref := subject.Context().Digest(d.Digest.String())
		b, err := fetchBundle(ref, opts...)
		if errors.Is(err, errNotBundle) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("fetch signature %s: %w", ref, err)
		}
		out = append(out, Found{Source: ref.String(), Bundle: b})
	}
	return out, nil
}

var errNotBundle = errors.New("not a kachow bundle artifact")

func fetchBundle(ref name.Digest, opts ...remote.Option) ([]byte, error) {
	img, err := remote.Image(ref, opts...)
	if err != nil {
		return nil, err
	}
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	if m.ArtifactType != envelope.BundleMediaType {
		return nil, errNotBundle
	}
	for _, l := range m.Layers {
		if l.MediaType != envelope.BundleMediaType {
			continue
		}
		if l.Size > maxBundleSize {
			return nil, fmt.Errorf("bundle is %d bytes, limit is %d", l.Size, maxBundleSize)
		}
		layer, err := img.LayerByDigest(l.Digest)
		if err != nil {
			return nil, err
		}
		rc, err := layer.Compressed()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, maxBundleSize))
	}
	return nil, fmt.Errorf("artifact has no %s layer", envelope.BundleMediaType)
}
