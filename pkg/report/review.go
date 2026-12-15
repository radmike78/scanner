package report

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"time"
)

// A review attests to a human decision. Trust in the reviewing key must be
// established independently of the snapshot and its producer.
type Review struct {
	Reviewer       string    `json:"reviewer"`
	KeyDigest      string    `json:"key_sha256"`
	DocumentDigest string    `json:"document_sha256"`
	Issued         time.Time `json:"issued_at"`
	Expires        time.Time `json:"expires_at"`
	Checked        time.Time `json:"checked_at"`
	Decisions      int       `json:"false_positive_decisions"`
}

type Decision struct {
	Verdict   string `json:"verdict"`
	Reason    string `json:"reason"`
	Reference string `json:"evidence_ref"`
}

type reviewDocument struct {
	Schema    string    `json:"schema"`
	Digest    string    `json:"snapshot_sha256"`
	Reviewer  string    `json:"reviewer"`
	Issued    time.Time `json:"issued_at"`
	Expires   time.Time `json:"expires_at"`
	Decisions []struct {
		Identity
		Decision
	} `json:"decisions"`
}

func boundedRead(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("invalid signed input size or read failure")
	}
	return b, nil
}

// ApplyReview authenticates the exact bytes before JSON decoding. It validates
// the complete decision set in scope before changing any proposal estimates.
func (p *Portfolio) ApplyReview(document, signature, trustedKey io.Reader, now time.Time) error {
	if p.Review != nil || now.IsZero() {
		return errors.New("expected an unreviewed portfolio and a verification time")
	}
	raw, fingerprint, err := authenticate(document, signature, trustedKey, 1<<20)
	if err != nil {
		return err
	}
	if p.Authentication != nil && fingerprint == p.Authentication.KeyDigest {
		return errors.New("snapshot producer cannot sign independent review decisions")
	}
	var d reviewDocument
	if json.Unmarshal(raw, &d, json.RejectUnknownMembers(true)) != nil || d.Schema != "krino.review/v1" || d.Digest != p.Digest || !label(d.Reviewer) || len(d.Decisions) == 0 || len(d.Decisions) > len(p.Findings) {
		return errors.New("invalid review document or snapshot mismatch")
	}
	if d.Issued.Before(p.Captured) || d.Issued.After(now) || !now.Before(d.Expires) || d.Expires.UTC().Year() > 9999 {
		return errors.New("review outside its validity window")
	}
	indices := make(map[Identity]int, len(p.Findings))
	for i, f := range p.Findings {
		indices[f.Identity] = i
	}
	targets := make([]int, len(d.Decisions))
	for i, item := range d.Decisions {
		if _, ok := indices[item.Identity]; !ok || item.Verdict != "false_positive" || !label(item.Reason) || !label(item.Reference) {
			return errors.New("invalid, repeated or out-of-scope review decision")
		}
		targets[i] = indices[item.Identity]
		delete(indices, item.Identity)
	}
	for i := range d.Decisions {
		item := &d.Decisions[i]
		f := &p.Findings[targets[i]]
		f.Decision = &item.Decision
		f.Proposal = ""
		f.Risk = Rank(*f)
		f.Intelligence = investigate(*f)
	}
	p.Review = &Review{Reviewer: d.Reviewer, KeyDigest: fingerprint, DocumentDigest: fmt.Sprintf("%x", sha256.Sum256(raw)), Issued: d.Issued.UTC(), Expires: d.Expires.UTC(), Checked: now.UTC(), Decisions: len(d.Decisions)}
	p.Actions = groupProposals(p.Findings)
	p.Shared = sharedChanges(p.Findings)
	p.buildCampaigns()
	return nil
}

// authenticate reads a bounded document once and verifies the same bytes
// the caller will parse. The fingerprint is over the public key's PKIX DER.
func authenticate(document, signature, trustedKey io.Reader, limit int64) ([]byte, string, error) {
	key, err := boundedRead(trustedKey, 4096)
	if err != nil {
		return nil, "", err
	}
	block, rest := pem.Decode(key)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 || string(pem.EncodeToMemory(block)) != string(key) {
		return nil, "", errors.New("expected one canonical PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, "", errors.New("expected an Ed25519 public key")
	}
	raw, err := boundedRead(document, limit)
	if err != nil {
		return nil, "", err
	}
	sig, err := boundedRead(signature, ed25519.SignatureSize)
	if err != nil || !ed25519.Verify(pub, raw, sig) {
		return nil, "", errors.New("signature verification failed")
	}

	return raw, fmt.Sprintf("%x", sha256.Sum256(block.Bytes)), nil
}
