package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

type Result struct {
	Time      time.Time
	Authority string
}

var client = &http.Client{Timeout: 30 * time.Second}

func DefaultRoots() *x509.CertPool {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM([]byte(defaultRootsPEM)) {
		panic("tsa: embedded root certificate is invalid")
	}
	return p
}

func LoadRoots(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s contains no PEM certificates", path)
	}
	return p, nil
}

func Request(ctx context.Context, url string, data []byte, roots *x509.CertPool) ([]byte, *Result, error) {
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, nil, err
	}
	body, err := timestamp.CreateRequest(bytes.NewReader(data), &timestamp.RequestOptions{
		Hash:         crypto.SHA256,
		Certificates: true,
		Nonce:        nonce,
	})
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("timestamp server returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	ts, err := timestamp.ParseResponse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("bad timestamp response: %w", err)
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 {
		return nil, nil, errors.New("timestamp response nonce does not match the request")
	}
	res, err := Verify(ts.RawToken, data, roots)
	if err != nil {
		return nil, nil, err
	}
	return ts.RawToken, res, nil
}

func Verify(token, data []byte, roots *x509.CertPool) (*Result, error) {
	if roots == nil {
		roots = DefaultRoots()
	}
	ts, err := timestamp.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("parse timestamp: %w", err)
	}
	if len(ts.Certificates) == 0 {
		return nil, errors.New("timestamp carries no certificates, cannot check who issued it")
	}
	switch ts.HashAlgorithm {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return nil, fmt.Errorf("timestamp uses unsupported hash %v", ts.HashAlgorithm)
	}
	h := ts.HashAlgorithm.New()
	h.Write(data)
	if !bytes.Equal(h.Sum(nil), ts.HashedMessage) {
		return nil, errors.New("timestamp was issued for different data")
	}
	p7, err := pkcs7.Parse(token)
	if err != nil {
		return nil, err
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return nil, errors.New("timestamp must have exactly one signer")
	}
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	err = p7.VerifyWithOpts(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   ts.Time,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	})
	if err != nil {
		return nil, fmt.Errorf("timestamp authority not trusted: %w", err)
	}
	return &Result{Time: ts.Time.UTC(), Authority: signer.Subject.CommonName}, nil
}
