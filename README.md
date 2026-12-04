# kachow

Post-quantum and hybrid signing for container images, online or fully offline.

kachow works like `cosign sign --key` / `cosign verify --key`, with three differences:

1. **Hybrid and non-lattice post-quantum signatures.** You can combine ML-DSA (lattice), SLH-DSA (hash-based) and Ed25519 (classical) in a single signature. Every part must verify, so the signature stays secure as long as any one of the underlying assumptions holds.
2. **Air-gapped verification.** You can verify an image that is in a `docker save` / `podman save` tar file, an OCI layout, or the local Docker or Podman cache, with no registry ([cosign#2985](https://github.com/sigstore/cosign/issues/2985)).
3. **Idempotent signing.** `--skip-if-signed` skips signing only if the image already carries a signature that *verifies* with your key ([cosign#5215](https://github.com/sigstore/cosign/issues/5215)).

> Status: a sketch or prototype. It has not been audited. Do not use it for production trust decisions yet.

## Build

Requires Go 1.27+ (for `crypto/mldsa`).

```sh
go build -o kachow ./cmd/kachow
go test ./...          # add -short to skip the slow SLH-DSA-128s test
```

## Usage

```sh
# 1. Keys. The password comes from KACHOW_PASSWORD or a terminal prompt.
kachow generate-key-pair                                   # ml-dsa-65+ed25519 (default)
kachow generate-key-pair --algorithm ml-dsa-65+slh-dsa-sha2-128s --output-prefix release
kachow algorithms                                          # list everything supported

# 2. Sign an image in a registry. Multi-arch indexes cover every platform.
kachow sign --key kachow.key registry.example.com/app:1.0
kachow sign --key kachow.key --skip-if-signed -a git_sha=abc123 registry.example.com/app:1.0
kachow sign --key kachow.key --bundle app.sig.json registry.example.com/app:1.0   # also save a bundle file

# 3. Verify in the registry.
kachow verify --key kachow.pub registry.example.com/app:1.0
kachow verify --key kachow.pub -a git_sha=abc123 --output json registry.example.com/app:1.0

# 4. Verify offline (air-gapped): image and bundle moved by file.
docker save -o app.tar registry.example.com/app:1.0
kachow verify --key kachow.pub --bundle app.sig.json docker-archive:app.tar
kachow verify --key kachow.pub --bundle app.sig.json oci:./app-layout
kachow verify --key kachow.pub --bundle app.sig.json docker-daemon:registry.example.com/app:1.0
kachow verify --key kachow.pub --bundle app.sig.json podman:registry.example.com/app:1.0

# 5. Verify a local image against signatures published in a registry.
kachow verify --key kachow.pub --signatures-from registry.example.com/app:1.0 docker-daemon:app:1.0

# 6. Sign a local image with no registry involved (air-gapped build machine).
kachow sign --key kachow.key --bundle app.sig.json docker-archive:app.tar
```

Target syntax: a plain reference means a registry. Other targets use a prefix: `docker-archive:`, `oci:` (optionally with `@sha256:…`), `docker-daemon:`, or `podman:`. These prefixes follow skopeo/podman conventions.

## How it works

### What is signed

The payload is an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md), wrapped in a [DSSE envelope](https://github.com/secure-systems-lab/dsse), the same container formats Sigstore uses. The statement lists:

- the subject: the repository name plus the manifest or index digest
- for every platform image, its **manifest digest** and its **config digest**
- optional annotations (`-a k=v`) and the signer's clock time

### Why config digests (offline verification)

`docker save`, `podman save` and local image caches rewrite manifests: layers get decompressed or recompressed, and metadata is added. The registry manifest digest therefore cannot be checked locally. This is the reason cosign can't do this today (see the discussion in #2985).

The **config digest** survives every one of those steps. It is the "Image ID" Docker and Podman show, and the config records the `diff_ids`, the SHA-256 hashes of every *uncompressed* layer. For a local image, kachow:

1. recomputes the config digest from the raw config bytes,
2. decompresses and hashes every layer and compares it with the `diff_ids`,
3. accepts a signature only if every local image's config digest is in the signed set.

A modified layer fails step 2. A modified config (env, entrypoint, user, ...) fails step 3. Registry targets bind to the manifest or index digest as usual. A single-platform manifest digest also matches a signature made over its multi-arch index.

### Signature storage in registries

Each signature is an OCI 1.1 artifact (`artifactType: application/vnd.kachow.bundle.v1+json`) whose `subject` is the signed image. It is found through the Referrers API, or through the standard `sha256-<digest>` tag fallback on older registries. The image itself is never modified. kachow coexists with cosign signatures on the same image.

### Hybrid ("composite") signatures

- An algorithm name like `ml-dsa-65+slh-dsa-sha2-128s+ed25519` means each component signs, and **all** must verify.
- Each component signs `"kachow/v1" || len(alg) || alg || message`, and ML-DSA/SLH-DSA also use the FIPS context string `kachow/v1`. A component lifted out of a hybrid signature therefore does not verify as a standalone signature (anti-stripping). There's a test for this.
- At least one component must be post-quantum, and two parameter sets from the same family can't be combined.

### Keys

PEM files (`KACHOW PRIVATE KEY` / `KACHOW PUBLIC KEY`) with `Algorithm` and `Key-Id` headers. Private keys are encrypted with AES-256-GCM, using a PBKDF2-SHA256 key (600k iterations), with the algorithm name authenticated as associated data. An empty password stores the key unencrypted, with a warning.

### Trusted dependencies only

| Purpose | Source |
|---|---|
| ML-DSA (FIPS 204), Ed25519, AES-GCM, PBKDF2 | Go standard library |
| SLH-DSA (FIPS 205) | `github.com/cloudflare/circl` (pure Go; the library Sigstore's policy accepts) |
| Registry, tarball, OCI layout | `github.com/google/go-containerregistry` (the library cosign uses) |
| Password prompt | `golang.org/x/term` |

There's no CLI framework and no Docker client library. `docker-daemon:` / `podman:` call the engine's own `image save`.

## Known limitations (sketch)

- **Key-based only.** No keyless/OIDC, transparency log, or trusted timestamps. `signedAt` is the signer's claim.
- **Own formats.** Bundles are standard DSSE + in-toto. The composite signature encoding and key files are kachow-specific: not wire-compatible with Sigstore Bundle v2 or the IETF composite-signature drafts.
- **`--skip-if-signed` race.** Two concurrent jobs can both sign. The result is a harmless duplicate, since registries offer no compare-and-swap.
- **Local engines.** `docker-daemon:` / `podman:` export the whole image to a temp file, which is slow for large images. The Podman path hasn't been tested in this environment yet.
- **Not handled yet.** Nested indexes, `oci-archive:` tar files (extract first, then use `oci:`), key rotation and revocation, and KMS/HSM keys.
- **Locally signed images.** An image signed as `docker-archive:` binds to config digests. It verifies as a local target, but not as a registry target, whose manifest digest differs.

## Layout

```
cmd/kachow/            CLI (stdlib flag)
internal/pqcrypto/     algorithms, composite construction, key files
internal/envelope/     DSSE envelope + in-toto statement
internal/imagesrc/     registry / docker-archive / oci / docker-daemon / podman sources, content verification
internal/attach/       OCI referrers push/list
internal/core/         sign, verify, --skip-if-signed (+ integration tests with an in-memory registry)
```
