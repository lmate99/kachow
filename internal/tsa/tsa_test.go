package tsa_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/lmate99/kachow/internal/tsa"
	"github.com/lmate99/kachow/internal/tsa/tsatest"
)

func TestEmbeddedRootIsPinned(t *testing.T) {
	pool := tsa.DefaultRoots()
	if len(pool.Subjects()) != 1 {
		t.Fatalf("expected exactly one embedded root, got %d", len(pool.Subjects()))
	}
	b, _ := os.ReadFile("roots.go")
	blk, _ := pem.Decode(b[strings.Index(string(b), "-----BEGIN"):])
	sum := sha256.Sum256(blk.Bytes)
	if got := hex.EncodeToString(sum[:]); got != tsa.DefaultRootFingerprint {
		t.Fatalf("embedded root fingerprint %s, want %s", got, tsa.DefaultRootFingerprint)
	}
	cert, _ := x509.ParseCertificate(blk.Bytes)
	if cert.Subject.CommonName != "DigiCert Trusted Root G4" {
		t.Fatalf("unexpected root %q", cert.Subject.CommonName)
	}
}

func TestRequestAndVerify(t *testing.T) {
	srv := tsatest.New(t)
	data := []byte("signature bytes")
	token, res, err := tsa.Request(context.Background(), srv.URL, data, srv.Roots)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Time.Equal(srv.Now) || res.Authority != "Test TSA" {
		t.Fatalf("unexpected result %+v", res)
	}
	if _, err := tsa.Verify(token, data, srv.Roots); err != nil {
		t.Fatal(err)
	}
	if _, err := tsa.Verify(token, []byte("other signature"), srv.Roots); err == nil || !strings.Contains(err.Error(), "different data") {
		t.Fatalf("timestamp for other data accepted: %v", err)
	}
	if _, err := tsa.Verify(token, data, nil); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("timestamp from untrusted authority accepted: %v", err)
	}
	bad := append([]byte(nil), token...)
	bad[len(bad)-10] ^= 0xff
	if _, err := tsa.Verify(bad, data, srv.Roots); err == nil {
		t.Fatal("tampered timestamp accepted")
	}
}

func TestLiveDefaultAuthority(t *testing.T) {
	if os.Getenv("KACHOW_LIVE_TSA") == "" {
		t.Skip("set KACHOW_LIVE_TSA=1 to test against " + tsa.DefaultURL)
	}
	data := []byte("kachow live timestamp test")
	token, res, err := tsa.Request(context.Background(), tsa.DefaultURL, data, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s at %s, token %d bytes", res.Authority, res.Time, len(token))
}
