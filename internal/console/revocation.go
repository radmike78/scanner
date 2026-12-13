package console

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"time"
)

// The offline profile accepts only a complete, direct issuer CRL. The
// administrator pins its exact DER digest in independently protected config.
type crlFile struct {
	Path   string `json:"path"`
	Digest string `json:"sha256"`
}
type revocations struct {
	issuer      []byte
	from, until time.Time
	serials     map[string]bool
}

func loadRevocations(cfg crlFile, caPEM []byte, at time.Time) (*revocations, error) {
	raw, err := privateFile(cfg.Path, 1<<20)
	if err != nil || hashHex(raw) != cfg.Digest {
		return nil, errConfig
	}
	// A single direct trust anchor makes the scope explicit. Do not accept
	// additional PEM blocks or ignore an invalid block before a usable CA.
	data := bytes.TrimSpace(caPEM)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Count(data, []byte("-----BEGIN")) != 1 {
		return nil, errConfig
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCRLSign == 0 || len(ca.SubjectKeyId) == 0 || at.Before(ca.NotBefore) || !at.Before(ca.NotAfter) {
		return nil, errConfig
	}
	list, err := x509.ParseRevocationList(raw)
	if err != nil || !bytes.Equal(raw, list.Raw) || list.CheckSignatureFrom(ca) != nil || list.Number == nil || list.Number.Sign() < 0 || !bytes.Equal(list.AuthorityKeyId, ca.SubjectKeyId) || !bytes.Equal(list.RawIssuer, ca.RawSubject) || at.Before(list.ThisUpdate) || !at.Before(list.NextUpdate) {
		return nil, errConfig
	}
	seen := map[string]bool{}
	for _, ext := range list.Extensions {
		oid := ext.Id.String()
		if seen[oid] || ext.Critical || oid != "2.5.29.20" && oid != "2.5.29.35" {
			return nil, errConfig
		}
		seen[oid] = true
	}
	r := &revocations{issuer: ca.Raw, from: list.ThisUpdate, until: list.NextUpdate, serials: map[string]bool{}}
	for _, item := range list.RevokedCertificateEntries {
		if item.SerialNumber == nil || item.SerialNumber.Sign() <= 0 || item.ReasonCode == 8 || len(item.Extensions) > 1 {
			return nil, errConfig
		}
		for _, ext := range item.Extensions {
			if ext.Critical || ext.Id.String() != "2.5.29.21" {
				return nil, errConfig
			}
		}
		serial := item.SerialNumber.String()
		if r.serials[serial] {
			return nil, errConfig
		}
		r.serials[serial] = true
	}
	return r, nil
}
func (r *revocations) allows(chain []*x509.Certificate, at time.Time) bool {
	if r == nil {
		return true
	}
	return len(chain) == 2 && bytes.Equal(chain[1].Raw, r.issuer) && !at.Before(r.from) && at.Before(r.until) && !r.serials[chain[0].SerialNumber.String()]
}
