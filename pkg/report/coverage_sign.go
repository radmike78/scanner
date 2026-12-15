package report

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"
)

// ImageOriginals opens a private, tenant-scoped object by approved asset,
// engine, kind ("report" or "inventory") and SHA-256. Use immutable storage
// with an independent access policy. The caller owns any I/O deadline.
type ImageOriginals func(asset, engine, kind, digest string) (io.ReadCloser, error)

var invalidOriginal = errors.New("missing, oversized or substituted original evidence")

func (open ImageOriginals) check(s *snapshot) error {
	var remaining int64 = 2 << 30
	count := 0
	for _, a := range s.Assets {
		for _, r := range a.Runs {
			if r.Image == nil && r.SourceHash == "" {
				continue
			}
			if r.Image == nil || !imageHash(r.SourceHash) {
				return invalidOriginal
			}
			for _, kind := range []string{"report", "inventory"} {
				expected := r.SourceHash
				if kind == "inventory" {
					expected = r.Image.Inventory
				}
				f, err := open(a.ID, r.Engine, kind, expected)
				if err != nil || f == nil {
					return invalidOriginal
				}
				h := sha256.New()
				limit := min(remaining, 128<<20)
				n, readErr := io.Copy(h, io.LimitReader(f, limit+1))
				closeErr := f.Close()
				if readErr != nil || closeErr != nil || n == 0 || n > limit || fmt.Sprintf("%x", h.Sum(nil)) != expected {
					return invalidOriginal
				}
				remaining -= n
			}
			count++
		}
	}
	if count == 0 {
		return invalidOriginal
	}
	return nil
}

// SignImageCoverage returns a detached Ed25519 signature on the exact input.
// Call only inside the trusted producer after engine-specific normalization
// and semantic validation. The policy and signer must be independently
// provisioned. Missing engines remain gaps. Never expose as a signing endpoint.
func SignImageCoverage(input, policy io.Reader, signer crypto.Signer, originals ImageOriginals, now time.Time) ([]byte, error) {
	if signer == nil || originals == nil {
		return nil, invalidOriginal
	}
	if k, ok := signer.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid producer key")
	}
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("expected Ed25519 producer")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	raw, err := boundedRead(input, maxSnapshotBytes)
	if err != nil {
		return nil, err
	}
	if _, err = checkedPortfolio(raw, fmt.Sprintf("%x", sha256.Sum256(der)), policy, "", now, func(string, string) (ImageOriginals, error) { return originals, nil }); err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, bytes.Clone(raw), crypto.Hash(0))
	if err != nil || !ed25519.Verify(pub, raw, sig) {
		return nil, errors.New("invalid producer signature")
	}
	return sig, nil
}
