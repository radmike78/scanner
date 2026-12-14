package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"time"

	"github.com/radmike78/scanner/pkg/control"
)

// The approval covers reviewed bytes, not an inferred product identity or
// entitlement to use a benchmark. Content is hashed as inert data.
type benchmarkApproval struct {
	Schema    string    `json:"schema"`
	Snapshot  string    `json:"snapshot_sha256"`
	Asset     string    `json:"asset"`
	Framework string    `json:"framework"`
	Profile   string    `json:"profile"`
	Rules     []string  `json:"rules"`
	Benchmark string    `json:"benchmark_sha256"`
	Results   string    `json:"results_sha256"`
	From      time.Time `json:"valid_from"`
	Until     time.Time `json:"expires_at"`
}

func AttachApprovedXCCDF(base, results, content, approval, sig, key io.Reader, id string, now time.Time) ([]byte, error) {
	data, _, err := authenticate(approval, sig, key, 65536)
	var a benchmarkApproval
	if err != nil || checkComplexity(data) != nil || json.Unmarshal(data, &a, json.RejectUnknownMembers(true)) != nil ||
		a.Schema != "krino.benchmark-approval/v1" || a.Asset != id || !label(id) || !label(a.Profile) || a.Framework != "DISA STIG" && a.Framework != "CIS" ||
		a.From.IsZero() || now.Before(a.From) || !now.Before(a.Until) || len(a.Rules) == 0 || len(a.Rules) > 256 {
		return nil, control.Invalid
	}
	s, pin, err := readSnapshot(base, false)
	if err != nil || pin != a.Snapshot || s.Captured.After(now) {
		return nil, control.Invalid
	}
	if _, err := s.assess(""); err != nil {
		return nil, control.Invalid
	}
	h := sha256.New()
	const budget = 128 << 20
	n, err := io.Copy(h, io.LimitReader(content, budget+1))
	if err != nil || n < 1 || n > budget || fmt.Sprintf("%x", h.Sum(nil)) != a.Benchmark {
		return nil, control.Invalid
	}
	raw, err := boundedRead(results, maxSnapshotBytes)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != a.Results {
		return nil, control.Invalid
	}
	claims, err := control.ProfileResults(raw, id, a.Profile)
	if err != nil {
		return nil, err
	}
	approved := map[string]bool{}
	for _, rule := range a.Rules {
		if !label(rule) || approved[rule] {
			return nil, control.Invalid
		}
		approved[rule] = true
	}
	byRule := map[string]control.Claim{}
	for _, claim := range claims {
		if !approved[claim.ID] {
			return nil, control.Invalid
		}
		byRule[claim.ID] = claim
	}
	for i := range s.Assets {
		w := &s.Assets[i]
		if w.ID != id {
			continue
		}
		if w.Posture == nil {
			w.Posture = &Posture{}
		}
		for _, rule := range a.Rules {
			item := ControlEvidence{Framework: a.Framework, ID: rule, Method: "missing", Approval: fmt.Sprintf("%x", sha256.Sum256(data))}
			if claim, ok := byRule[rule]; ok {
				item.Method, item.Result, item.Digest = claim.Method, claim.Result, a.Results
			}
			w.Posture.Controls = append(w.Posture.Controls, item)
		}
		return encodeEnriched(s)
	}
	return nil, control.Invalid
}
