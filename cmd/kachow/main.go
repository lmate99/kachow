package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"golang.org/x/term"

	"github.com/lmate99/kachow/internal/core"
	"github.com/lmate99/kachow/internal/pqcrypto"
	"github.com/lmate99/kachow/internal/tsa"
)

const version = "0.1.0-sketch"

const usage = `kachow - post-quantum container image signing

Usage:
  kachow generate-key-pair [--algorithm ALG] [--output-prefix NAME]
  kachow sign   --key FILE [--bundle FILE] [--no-upload] [--skip-if-signed] [-a k=v]...
                [--timestamp on|off] [--timestamp-url URL] [--timestamp-roots FILE] TARGET
  kachow verify --key FILE [--key FILE]... [--bundle FILE]... [--signatures-from REF] [-a k=v]...
                [--require-timestamp] [--timestamp-roots FILE] [--output json] TARGET
  kachow algorithms
  kachow version

Targets:
  registry.example.com/app:1.0      image in an OCI registry
  docker-archive:image.tar          output of 'docker save' / 'podman save'
  oci:./layout[@sha256:...]         OCI image layout directory
  docker-daemon:app:1.0             image in the local Docker cache
  podman:app:1.0                    image in the local Podman cache

Private key password: read from KACHOW_PASSWORD, otherwise prompted on a terminal.
Registry credentials: taken from your docker/podman login (~/.docker/config.json).
Trusted timestamps: on by default, from ` + tsa.DefaultURL + `.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	switch args[0] {
	case "generate-key-pair":
		return cmdGenerate(args[1:])
	case "sign":
		return cmdSign(ctx, args[1:])
	case "verify":
		return cmdVerify(ctx, args[1:])
	case "algorithms":
		return cmdAlgorithms()
	case "version":
		fmt.Println("kachow", version)
		return nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q (see 'kachow help')", args[0])
}

func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate-key-pair", flag.ContinueOnError)
	algName := fs.String("algorithm", pqcrypto.DefaultAlgorithm, "signature algorithm; combine with '+' for a hybrid (see 'kachow algorithms')")
	prefix := fs.String("output-prefix", "kachow", "write PREFIX.key and PREFIX.pub")
	force := fs.Bool("force", false, "overwrite existing key files")
	if _, err := parseArgs(fs, args, 0); err != nil {
		return err
	}
	alg, err := pqcrypto.ParseAlgorithm(*algName)
	if err != nil {
		return err
	}
	keyPath, pubPath := *prefix+".key", *prefix+".pub"
	if !*force {
		for _, p := range []string{keyPath, pubPath} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s exists (use --force to overwrite)", p)
			}
		}
	}
	pw, err := password(true)
	if err != nil {
		return err
	}
	if len(pw) == 0 {
		fmt.Fprintln(os.Stderr, "WARNING: empty password, the private key will be stored UNENCRYPTED")
	}
	fmt.Fprintf(os.Stderr, "Generating %s key pair...\n", alg.Name())
	key, err := pqcrypto.GenerateKey(alg)
	if err != nil {
		return err
	}
	privPEM, err := pqcrypto.MarshalPrivateKey(key, pw)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, privPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, pqcrypto.MarshalPublicKey(key.Public()), 0o644); err != nil {
		return err
	}
	fmt.Printf("Private key written to %s\nPublic key written to %s\nKey ID: %s\n", keyPath, pubPath, key.Public().KeyID())
	return nil
}

func cmdSign(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "private key file (required)")
	bundle := fs.String("bundle", "", "also write the signature bundle to FILE (required for local targets)")
	noUpload := fs.Bool("no-upload", false, "do not attach the signature in the registry")
	skip := fs.Bool("skip-if-signed", false, "do nothing if the image already has a signature that verifies with this key")
	insecure := fs.Bool("insecure", false, "allow plain-HTTP registries")
	ann := kvFlag{}
	fs.Var(ann, "a", "annotation key=value to include in the signed payload (repeatable)")
	stamp := onOff(true)
	fs.Var(&stamp, "timestamp", "get an RFC 3161 trusted timestamp: on or off (off for offline signing)")
	stampURL := fs.String("timestamp-url", tsa.DefaultURL, "RFC 3161 timestamp authority URL")
	stampRoots := fs.String("timestamp-roots", "", "PEM file of trusted timestamp authority roots (default: built-in DigiCert root)")
	pos, err := parseArgs(fs, args, 1)
	if err != nil {
		return err
	}
	if *keyPath == "" {
		return errors.New("--key is required")
	}
	key, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	c, err := common(*insecure, *stampRoots)
	if err != nil {
		return err
	}
	opts := core.SignOptions{
		Common:       c,
		Target:       pos[0],
		Key:          key,
		BundlePath:   *bundle,
		Upload:       !*noUpload,
		SkipIfSigned: *skip,
		Annotations:  ann,
	}
	if stamp {
		opts.TimestampURL = *stampURL
	}
	res, err := core.Sign(ctx, opts)
	if err != nil {
		return err
	}
	if res.Skipped {
		fmt.Printf("Skipping %s: %s\n", res.Subject, res.SkipReason)
		return nil
	}
	fmt.Printf("Signed %s\n  algorithm: %s\n  key id:    %s\n", res.Subject, res.Algorithm, res.KeyID)
	for _, im := range res.Images {
		fmt.Printf("  image:     %-14s config %s\n", orDash(im.Platform), im.ConfigDigest)
	}
	if res.Timestamp != nil {
		fmt.Printf("  timestamp: %s by %s\n", res.Timestamp.Time.Format("2006-01-02 15:04:05 MST"), res.Timestamp.Authority)
	} else {
		fmt.Printf("  timestamp: none\n")
	}
	if res.Pushed != "" {
		fmt.Printf("  attached:  %s\n", res.Pushed)
	}
	if res.BundlePath != "" {
		fmt.Printf("  bundle:    %s\n", res.BundlePath)
	}
	return nil
}

func cmdVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	keys := listFlag{}
	bundles := listFlag{}
	fs.Var(&keys, "key", "trusted public key file (repeatable; any one may match)")
	fs.Var(&bundles, "bundle", "signature bundle file to check (repeatable; enables offline verification)")
	sigFrom := fs.String("signatures-from", "", "registry reference whose attached signatures to check (for local targets)")
	output := fs.String("output", "text", "output format: text or json")
	insecure := fs.Bool("insecure", false, "allow plain-HTTP registries")
	ann := kvFlag{}
	fs.Var(ann, "a", "require annotation key=value in the signed payload (repeatable)")
	requireTS := fs.Bool("require-timestamp", false, "reject signatures without a valid trusted timestamp")
	stampRoots := fs.String("timestamp-roots", "", "PEM file of trusted timestamp authority roots (default: built-in DigiCert root)")
	pos, err := parseArgs(fs, args, 1)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("--key is required")
	}
	var pubs []*pqcrypto.PublicKey
	for _, p := range keys {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		k, err := pqcrypto.ParsePublicKey(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		pubs = append(pubs, k)
	}
	c, err := common(*insecure, *stampRoots)
	if err != nil {
		return err
	}
	res, err := core.Verify(ctx, core.VerifyOptions{
		Common:           c,
		Target:           pos[0],
		Keys:             pubs,
		BundlePaths:      bundles,
		SignaturesFrom:   *sigFrom,
		Annotations:      ann,
		RequireTimestamp: *requireTS,
	})
	if err != nil {
		return err
	}
	if *output == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("Verified %s\n", res.Target)
	for _, s := range res.Signatures {
		fmt.Printf("  signature: %s\n    algorithm:  %s\n    key id:     %s\n    matched by: %s\n    signed as:  %s\n    signed at:  %s (signer's clock)\n",
			s.Source, s.Algorithm, s.KeyID, s.MatchedBy, s.SignedName, s.SignedAt.Format("2006-01-02 15:04:05 MST"))
		if s.Timestamp != nil {
			fmt.Printf("    timestamp:  %s by %s (RFC 3161, verified)\n", s.Timestamp.Format("2006-01-02 15:04:05 MST"), s.TSA)
		} else {
			fmt.Printf("    timestamp:  none\n")
		}
		for k, v := range s.Annotations {
			fmt.Printf("    annotation: %s=%s\n", k, v)
		}
	}
	return nil
}

func cmdAlgorithms() error {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ALGORITHM\tFAMILY\tPOST-QUANTUM\tPUBLIC KEY\tSIGNATURE")
	for _, a := range pqcrypto.Components() {
		fmt.Fprintf(w, "%s\t%s\t%v\t%d B\t%d B\n", a.Name, a.Family, a.PQ, a.PublicKeySize, a.SignatureSize)
	}
	w.Flush()
	fmt.Println("\nCombine algorithms from different families with '+'. All parts must verify.")
	fmt.Println("Recommended:")
	for _, r := range pqcrypto.Recommended {
		fmt.Printf("  %-38s %s\n", r.Name, r.Why)
	}
	return nil
}

func common(insecure bool, tsaRoots string) (core.Common, error) {
	c := core.Common{
		RemoteOpts: []remote.Option{
			remote.WithAuthFromKeychain(authn.DefaultKeychain),
			remote.WithUserAgent("kachow/" + version),
		},
		Log: os.Stderr,
	}
	if insecure {
		c.NameOpts = append(c.NameOpts, name.Insecure)
	}
	if tsaRoots != "" {
		roots, err := tsa.LoadRoots(tsaRoots)
		if err != nil {
			return c, err
		}
		c.TSARoots = roots
	}
	return c, nil
}

type onOff bool

func (o *onOff) String() string {
	if *o {
		return "on"
	}
	return "off"
}

func (o *onOff) Set(v string) error {
	switch strings.ToLower(v) {
	case "on", "true", "yes", "1":
		*o = true
	case "off", "false", "no", "0":
		*o = false
	default:
		return fmt.Errorf("must be on or off, got %q", v)
	}
	return nil
}

func loadPrivateKey(path string) (*pqcrypto.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pw []byte
	if pqcrypto.PrivateKeyEncrypted(b) {
		if pw, err = password(false); err != nil {
			return nil, err
		}
	}
	return pqcrypto.ParsePrivateKey(b, pw)
}

func password(confirm bool) ([]byte, error) {
	if v, ok := os.LookupEnv("KACHOW_PASSWORD"); ok {
		return []byte(v), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("no terminal for a password prompt: set KACHOW_PASSWORD")
	}
	fmt.Fprint(os.Stderr, "Private key password: ")
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil || !confirm {
		return pw, err
	}
	fmt.Fprint(os.Stderr, "Confirm password: ")
	pw2, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if string(pw) != string(pw2) {
		return nil, errors.New("passwords do not match")
	}
	return pw, nil
}

func parseArgs(fs *flag.FlagSet, args []string, wantPos int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) != wantPos {
		if wantPos == 0 {
			return nil, fmt.Errorf("unexpected argument %q", pos[0])
		}
		return nil, fmt.Errorf("expected exactly %d image target, got %d", wantPos, len(pos))
	}
	return pos, nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

type kvFlag map[string]string

func (m kvFlag) String() string { return "" }
func (m kvFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("annotation %q must be key=value", v)
	}
	m[k] = val
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
