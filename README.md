# kachow

Post-quantum and hybrid signing for container images, online or fully offline.

## Features

- **Post-quantum signatures.** ML-DSA-44/65/87 (FIPS 204) and all 12 SLH-DSA parameter sets (FIPS 205).
- **Hybrid signatures.** Combine lattice, hash-based and classical (Ed25519) algorithms, for example `ml-dsa-65+slh-dsa-sha2-128s+ed25519`. Every part must verify, and a part cut out of a hybrid signature does not pass as a standalone signature.
- **Registry signing.** Signatures are stored as OCI 1.1 referrer artifacts next to the image, with a tag fallback for older registries. The image is never modified. A multi-arch image is covered by one signature.
- **Trusted timestamps.** On by default: every signature gets an RFC 3161 timestamp from DigiCert's public timestamp server, proving when it was signed. Use your own server with `--timestamp-url`, or turn it off with `--timestamp off`.
- **Offline signing.** Sign a local image and write a portable bundle file. With `--timestamp off`, no network services are needed.
- **Offline verification.** Verify an image from a `docker save` / `podman save` tar file, an OCI layout folder, or the local Docker or Podman cache, without a registry.
- **Tamper detection for local images.** Every layer is rehashed against the image config before a signature is accepted.
- **`--skip-if-signed`.** Skips signing only if the image already has a signature that verifies with your key and covers this exact image.
- **Signed annotations.** Add `-a key=value` when signing; require them when verifying.
- **Multiple trusted keys.** Verification accepts any of several public keys, which helps with key rotation.
- **Password-encrypted private keys.** AES-256-GCM with a PBKDF2-SHA256 derived key.
- **Standard payload formats.** DSSE envelope and in-toto Statement v1.
- **JSON output** for automation.
- **Minimal, trusted dependencies.** Go standard library, Cloudflare CIRCL, go-containerregistry and digitorus/timestamp.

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

# 6. Sign a local image with no registry or internet (air-gapped build machine).
kachow sign --key kachow.key --bundle app.sig.json --timestamp off docker-archive:app.tar

# 7. Timestamps: on by default. Use another server, or require them when verifying.
kachow sign --key kachow.key --timestamp-url https://tsa.example.com/tsr --timestamp-roots tsa-root.pem registry.example.com/app:1.0
kachow verify --key kachow.pub --require-timestamp registry.example.com/app:1.0
```

Target syntax: a plain reference means a registry. Other targets use a prefix: `docker-archive:`, `oci:` (optionally with `@sha256:…`), `docker-daemon:`, or `podman:`. These prefixes follow skopeo/podman conventions.

## How it works

### What is signed

The payload is an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md), wrapped in a [DSSE envelope](https://github.com/secure-systems-lab/dsse), both open standards. The statement lists:

- the subject: the repository name plus the manifest or index digest
- for every platform image, its **manifest digest** and its **config digest**
- optional annotations (`-a k=v`) and the signer's clock time

### Why config digests (offline verification)

`docker save`, `podman save` and local image caches rewrite manifests: layers get decompressed or recompressed, and metadata is added. The registry manifest digest therefore cannot be checked locally.

The **config digest** survives every one of those steps. It is the "Image ID" Docker and Podman show, and the config records the `diff_ids`, the SHA-256 hashes of every *uncompressed* layer. For a local image, kachow:

1. recomputes the config digest from the raw config bytes,
2. decompresses and hashes every layer and compares it with the `diff_ids`,
3. accepts a signature only if every local image's config digest is in the signed set.

A modified layer fails step 2. A modified config (env, entrypoint, user, ...) fails step 3. Registry targets bind to the manifest or index digest as usual. A single-platform manifest digest also matches a signature made over its multi-arch index.

### Signature storage in registries

Each signature is an OCI 1.1 artifact (`artifactType: application/vnd.kachow.bundle.v1+json`) whose `subject` is the signed image. It is found through the Referrers API, or through the standard `sha256-<digest>` tag fallback on older registries. The image itself is never modified. Other artifacts attached to the same image (SBOMs, other signatures) are left alone.

### Hybrid ("composite") signatures

- An algorithm name like `ml-dsa-65+slh-dsa-sha2-128s+ed25519` means each component signs, and **all** must verify.
- Each component signs `"kachow/v1" || len(alg) || alg || message`, and ML-DSA/SLH-DSA also use the FIPS context string `kachow/v1`. A component lifted out of a hybrid signature therefore does not verify as a standalone signature (anti-stripping). There's a test for this.
- At least one component must be post-quantum, and two parameter sets from the same family can't be combined.

### Keys

PEM files (`KACHOW PRIVATE KEY` / `KACHOW PUBLIC KEY`) with `Algorithm` and `Key-Id` headers. Private keys are encrypted with AES-256-GCM, using a PBKDF2-SHA256 key (600k iterations), with the algorithm name authenticated as associated data. An empty password stores the key unencrypted, with a warning.

### Trusted timestamps

After signing, kachow sends the SHA-256 of the signature to an RFC 3161 timestamp authority (default `http://timestamp.digicert.com`). The authority returns a signed token saying "this existed at time T", which is stored in the bundle next to the signature (`rfc3161Timestamp`). Plain HTTP is fine: the token is signed, and a random nonce prevents replay.

When verifying, kachow checks that the token is for this exact signature, that it was signed by a timestamp authority certificate, and that this certificate chains to a trusted root at time T. The DigiCert root is built in, pinned by fingerprint and identical to the one in the OS trust stores, so it works offline too. Use `--timestamp-roots` for other authorities. A signature with an invalid timestamp is rejected. One with no timestamp is accepted unless `--require-timestamp` is set.

### Trusted dependencies only

| Purpose | Source |
|---|---|
| ML-DSA (FIPS 204), Ed25519, AES-GCM, PBKDF2 | Go standard library |
| SLH-DSA (FIPS 205) | `github.com/cloudflare/circl` (pure Go) |
| Registry, tarball, OCI layout | `github.com/google/go-containerregistry` |
| RFC 3161 timestamp tokens | `github.com/digitorus/timestamp` and `github.com/digitorus/pkcs7` |
| Password prompt | `golang.org/x/term` |

There's no CLI framework and no Docker client library. `docker-daemon:` / `podman:` call the engine's own `image save`.

## Known limitations (sketch)

- **Key-based only.** No keyless/OIDC or transparency log. `signedAt` is the signer's claim; the RFC 3161 timestamp is the trusted time.
- **Timestamps are not post-quantum.** Timestamp authorities sign their tokens with RSA or ECDSA today.
- **Own formats.** Bundles are standard DSSE + in-toto. The composite signature encoding and key files are kachow-specific: not wire-compatible with other signing tools or the IETF composite-signature drafts.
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
