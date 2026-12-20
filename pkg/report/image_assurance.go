package report

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"
)

// ImageTrial contains only public verification material and private records.
// The assessor does not need (and must not receive) the producer signing key.
type ImageTrial struct {
	Results, ResultsSignature, Policy, PolicySignature io.Reader
	Snapshot, Signature                                io.Reader
	Originals                                          ImageOriginals
}

type changeOrder struct {
	Schema    string    `json:"schema"`
	Tenant    string    `json:"tenant"`
	Before    string    `json:"before_sha256"`
	After     string    `json:"after_sha256"`
	Assessor  string    `json:"assessor_key_sha256"`
	Package   string    `json:"package"`
	Ecosystem string    `json:"ecosystem"`
	Installed string    `json:"installed"`
	Candidate string    `json:"candidate"`
	Advisory  string    `json:"advisory"`
	Expires   time.Time `json:"expires_at"`
}

type engineChange struct {
	Before  RunCoverage `json:"before"`
	After   RunCoverage `json:"after"`
	Added   []Software  `json:"added"`
	Removed []Software  `json:"removed"`
}

type trial struct {
	*Portfolio
	inventories map[string]map[Software]string
}

var invalidTrial = errors.New("missing, stale, incomplete or mismatched image trial evidence")

func (t ImageTrial) independentlyRead(producer, reviewer []byte) (trial, error) {
	inv := map[string]map[Software]string{}
	capture := func(engine string, items []component) error {
		if inv[engine] != nil {
			return invalidTrial
		}
		inv[engine] = map[Software]string{}
		for _, item := range items {
			inv[engine][Software{Type: item.Type, Name: item.Name, Version: item.Version}] = item.ID
		}
		return nil
	}
	var until time.Time
	regenerated, policy, err := deriveImageCoverage(ProducerInput{Results: t.Results, ResultsSignature: t.ResultsSignature, Policy: t.Policy, PolicySignature: t.PolicySignature, Reviewer: bytes.NewReader(reviewer), Originals: t.Originals}, capture, &until)
	if err != nil || len(inv) != 4 {
		return trial{}, invalidTrial
	}
	raw, err := boundedRead(t.Snapshot, maxSnapshotBytes)
	if err != nil || !bytes.Equal(raw, regenerated) {
		return trial{}, invalidTrial
	}
	p, err := ReadVerifiedImagePortfolio(bytes.NewReader(raw), t.Signature, bytes.NewReader(producer), bytes.NewReader(policy), "", time.Now(), func(string, string) (ImageOriginals, error) { return t.Originals, nil })
	if err != nil || !time.Now().Before(until) || p.Authentication.Gaps != 0 || len(p.Coverage) != 4 || p.Totals.Assets != 1 {
		return trial{}, invalidTrial
	}
	return trial{p, inv}, nil
}

func delta(a, b map[Software]string) []Software {
	d := maps.Clone(a)
	for k := range b {
		delete(d, k)
	}
	return slices.SortedFunc(maps.Keys(d), func(x, y Software) int {
		return cmp.Or(cmp.Compare(x.Type, y.Type), cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version))
	})
}

// AssessImageChange independently authenticates both approved exchanges and
// their original evidence. A signed comparison never authorizes deployment.
func AssessImageChange(before, after ImageTrial, order, signature, producerKey, reviewerKey io.Reader, signer ed25519.PrivateKey) (body, sig []byte, blocked bool, err error) {
	reject := func() ([]byte, []byte, bool, error) { return nil, nil, true, invalidTrial }
	if len(signer) != ed25519.PrivateKeySize {
		return reject()
	}
	reviewer, err := boundedRead(reviewerKey, 4096)
	if err != nil {
		return reject()
	}
	producer, err := boundedRead(producerKey, 4096)
	if err != nil {
		return reject()
	}
	raw, authority, err := authenticate(order, signature, bytes.NewReader(reviewer), 8192)
	var c changeOrder
	der, e := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || e != nil || json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil ||
		c.Schema != "krino.image-change/v1" || !label(c.Tenant) || !label(c.Package) || !engineName.MatchString(c.Ecosystem) ||
		!label(c.Installed) || !label(c.Candidate) || c.Installed == c.Candidate || !label(c.Advisory) ||
		c.Assessor != fmt.Sprintf("%x", sha256.Sum256(der)) || c.Assessor == authority || !time.Now().Before(c.Expires) {
		return reject()
	}
	a, err := before.independentlyRead(producer, reviewer)
	if err != nil || a.Digest != c.Before || a.Authentication.KeyDigest == c.Assessor {
		return reject()
	}
	b, err := after.independentlyRead(producer, reviewer)
	if err != nil || b.Digest != c.After || !a.Captured.Before(b.Captured) {
		return reject()
	}
	changes := []engineChange{}
	holds := []string{}
	for i, prev := range a.Coverage {
		next := b.Coverage[i]
		if prev.Asset == next.Asset || prev.Kind != next.Kind || prev.App != next.App || prev.Engine != next.Engine ||
			prev.Version != next.Version || prev.Feed != next.Feed || prev.Lineage != next.Lineage || prev.Image == nil || next.Image == nil ||
			prev.Image.Configuration != next.Image.Configuration || prev.Image.Platform != next.Image.Platform ||
			prev.Image.Grype != next.Image.Grype || (prev.Image.Grype.Bytes != 0 && prev.Image.Grype.Scope != c.Tenant) || prev.Image.Database != next.Image.Database || !prev.Image.Issued.Equal(next.Image.Issued) || !prev.Image.Expires.Equal(next.Image.Expires) {
			return reject()
		}
		x, y := a.inventories[prev.Engine], b.inventories[prev.Engine]
		removed, added := delta(x, y), delta(y, x)
		if len(removed) != 1 || len(added) != 1 || removed[0] != (Software{Type: c.Ecosystem, Name: c.Package, Version: c.Installed}) ||
			added[0] != (Software{Type: c.Ecosystem, Name: c.Package, Version: c.Candidate}) {
			holds = append(holds, prev.Engine+": package delta differs from the authorized replacement")
		}
		changes = append(changes, engineChange{prev, next, added, removed})
	}
	// Do not let a version change disguise a persistent advisory as resolved.
	type issue struct{ engine, advisory, component string }
	prior := map[issue]bool{}
	targeted := false
	for _, f := range a.Findings {
		for _, ev := range f.Evidence {
			prior[issue{ev.Engine, f.Advisory, f.Component}] = true
			id := a.inventories[ev.Engine][Software{Type: c.Ecosystem, Name: c.Package, Version: c.Installed}]
			if f.Advisory == c.Advisory && f.Component == id && f.Installed == c.Installed && ev.Disposition == "affected" && !f.Conflict && !f.Intelligence.Incident && f.Intelligence.Confidence != "conflicting" && len(f.Overlap.Disagreements) == 0 {
				targeted = true
			}
		}
	}
	if !targeted {
		holds = append(holds, "Explicit undisputed baseline affectedness required")
	}
	introduced := []Identity{}
	for _, f := range b.Findings {
		for _, ev := range f.Evidence {
			if !prior[issue{ev.Engine, f.Advisory, f.Component}] {
				introduced = append(introduced, f.Identity)
				break
			}
		}
	}
	if len(b.Findings) > 0 {
		holds = append(holds, "Candidate observations require independent review")
	}
	until := c.Expires
	for _, v := range []time.Time{a.Authentication.ValidUntil, b.Authentication.ValidUntil} {
		if v.Before(until) {
			until = v
		}
	}
	blocked = len(holds) > 0
	body, err = json.Marshal(map[string]any{
		"schema": "krino.image-change-evidence/v1", "order": c, "order_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)),
		"reviewer_key_sha256": authority, "producer_key_sha256": a.Authentication.KeyDigest, "valid_until": until,
		"before_policy_sha256": a.Authentication.PolicyDigest, "after_policy_sha256": b.Authentication.PolicyDigest,
		"engines": changes, "newly_reported": introduced, "candidate_observations": len(b.Findings),
		"holds": holds, "comparison_blocked": blocked, "production_authorized": false,
		"closure_verified": false, "verification_required": "Package comparison only. Require explicit fixed evidence, independent application tests and verified recovery before closure.",
	}, json.Deterministic(true))
	if err != nil || len(body) > maxSnapshotBytes || !time.Now().Before(until) {
		return reject()
	}
	sig = ed25519.Sign(signer, body)
	if !time.Now().Before(until) || !ed25519.Verify(signer.Public().(ed25519.PublicKey), body, sig) {
		return reject()
	}
	return body, sig, blocked, nil
}
