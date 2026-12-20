package report

import (
	"bytes"
	"crypto"

	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"time"
)

// ImageDatabaseLimit is the default shared by the Grype volume reader, both evidence
// adapters and the signed producer. It never raises unrelated object limits.
const ImageDatabaseLimit int64 = 2 << 30

// ProducerInput is an offline, administrator-approved exchange. The reviewer
// approves the policy and binds the exact exchange to it. The snapshot
// signer cannot be the reviewer.
type ProducerInput struct {
	Results, ResultsSignature, Policy, PolicySignature, Reviewer io.Reader
	Originals                                                    ImageOriginals
	Signer                                                       crypto.Signer
}

var errProducer = errors.New("unapproved, inconsistent or incomplete image evidence")

// ProduceImageCoverage derives observations from the original engine documents.
// It cannot attest execution, the honesty of a producer or vendor authenticity.
func ProduceImageCoverage(in ProducerInput) ([]byte, []byte, error) {
	if in.Signer == nil {
		return nil, nil, errProducer
	}
	var until time.Time
	snapshot, policy, err := deriveImageCoverage(in, nil, &until)
	if err != nil {
		return nil, nil, err
	}
	sig, err := SignImageCoverage(bytes.NewReader(snapshot), bytes.NewReader(policy), in.Signer, in.Originals, time.Now())
	if err != nil {
		return nil, nil, errProducer
	}
	if !time.Now().Before(until) {
		return nil, nil, errProducer
	}
	return snapshot, sig, nil
}

// The independent assessor repeats normalization without a producer secret.
// Expose only inventories checked against the exact approved evidence.
func deriveImageCoverage(in ProducerInput, inventory func(string, []component) error, deadline *time.Time) ([]byte, []byte, error) {
	if in.Originals == nil {
		return nil, nil, errProducer
	}
	key, err := boundedRead(in.Reviewer, 4096)
	if err != nil {
		return nil, nil, errProducer
	}
	policy, reviewer, err := authenticate(in.Policy, in.PolicySignature, bytes.NewReader(key), maxSnapshotBytes)
	if err != nil {
		return nil, nil, errProducer
	}
	raw, err := boundedRead(in.Results, maxSnapshotBytes)
	if err != nil {
		return nil, nil, errProducer
	}
	binding := fmt.Sprintf("krino.image-review/v1\n%x\n%x\n", sha256.Sum256(policy), sha256.Sum256(raw))
	_, _, err = authenticate(bytes.NewBufferString(binding), in.ResultsSignature, bytes.NewReader(key), int64(len(binding)))
	if err != nil {
		return nil, nil, errProducer
	}
	now := time.Now()
	var c coveragePolicy
	_, until, err := CoverageWindow(policy, now)
	if err != nil || json.Unmarshal(policy, &c) != nil || c.Schema != "krino.coverage/v2" || c.KeyDigest == reviewer {
		return nil, nil, errProducer
	}
	var normalized bytes.Buffer
	if _, err = ImportResults(bytes.NewReader(raw), &normalized); err != nil {
		return nil, nil, errProducer
	}
	s, _, err := decodeSnapshot(normalized.Bytes(), false)
	if err != nil {
		return nil, nil, errProducer
	}
	if limit := s.Captured.Add(time.Duration(c.MaxAge) * time.Second); limit.Before(until) {
		until = limit
	}
	if !now.Before(until) || s.Captured.Before(c.From) || s.Captured.After(now) {
		return nil, nil, errProducer
	}
	approved := map[string]requiredAsset{}
	for _, a := range c.Assets {
		approved[a.ID] = a
	}
	var doc resultDocument
	if json.Unmarshal(raw, &doc) != nil {
		return nil, nil, errProducer
	}
	checked := map[string]int64{}
	var remaining int64 = 8 << 30
	for i := range s.Assets {
		a := &s.Assets[i]
		if len(doc.Assets[i].Documents) != 0 {
			return nil, nil, errProducer
		}
		want, ok := approved[a.ID]
		if !ok || want.App != a.App {
			return nil, nil, errProducer
		}
		a.Kind = want.Kind
		for j := range a.Runs {
			r := &a.Runs[j]
			if r.SourceHash == "" {
				continue
			}
			var x *ImageEvidence
			for _, e := range want.Engines {
				if e.Engine == r.Engine && r.Version == e.Version && r.Feed == e.Feed && r.Lineage == e.Lineage {
					x = e.Image
				}
			}
			if x == nil {
				return nil, nil, errProducer
			}
			r.Image = x
			// Verify the exact approved settings and database bytes, once per pin.
			budget := x.Grype.DatabaseBudget(r.Engine, r.Version, x.Database, x.Issued, x.Expires)
			if budget == 0 {
				return nil, nil, errProducer
			}
			for _, obj := range []struct {
				kind, pin string
				max       int64
			}{{"configuration", x.Configuration, 4 << 20}, {"database", x.Database, budget}} {
				exact := obj.kind == "database" && x.Grype.Bytes != 0
				if size, ok := checked[obj.kind+obj.pin]; ok {
					if size > obj.max || exact && size != obj.max {
						return nil, nil, errProducer
					}
					continue
				}
				f, err := in.Originals(a.ID, r.Engine, obj.kind, obj.pin)
				if err != nil || f == nil {
					return nil, nil, errProducer
				}
				h := sha256.New()
				n, err := io.Copy(h, io.LimitReader(f, min(remaining, obj.max)+1))
				if closeErr := f.Close(); closeErr != nil || err != nil || n < 1 || exact && n != obj.max || n > min(remaining, obj.max) || fmt.Sprintf("%x", h.Sum(nil)) != obj.pin {
					return nil, nil, errProducer
				}
				remaining -= n
				checked[obj.kind+obj.pin] = n
			}
			f, err := in.Originals(a.ID, r.Engine, "inventory", x.Inventory)
			if err != nil || f == nil {
				return nil, nil, errProducer
			}
			b, err := boundedRead(f, maxSnapshotBytes)
			if closeErr := f.Close(); closeErr != nil || err != nil || int64(len(b)) > remaining {
				return nil, nil, errProducer
			}
			remaining -= int64(len(b))
			items, idx, err := decodeEngineInventory(b, x)
			if err != nil {
				return nil, nil, err
			}
			src := doc.Assets[i].Runs[j]
			// A result matched in the union inventory must also resolve to the
			// same installed identity in this engine's private inventory.
			local, err := idx.normalize(a.ID, src, maxObservations)
			if err != nil || !idx.corresponds(src, items) || inventory != nil && inventory(r.Engine, items) != nil {
				return nil, nil, errProducer
			}
			original, err := json.Marshal(r.Observations)
			observed, e := json.Marshal(local.Observations)
			if err != nil || e != nil || !bytes.Equal(original, observed) {
				return nil, nil, errProducer
			}
		}
	}
	snapshot, err := json.Marshal(s, json.Deterministic(true))
	if err != nil {
		return nil, nil, errProducer
	}
	if !time.Now().Before(until) {
		return nil, nil, errProducer
	}
	*deadline = until
	return snapshot, policy, nil
}

func (idx componentIndex) corresponds(r resultRun, items []component) bool {
	switch r.Engine {
	case "trivy":
		var raw struct {
			Results []struct {
				Packages []struct {
					Name    string `json:"Name"`
					Version string `json:"Version"`
				} `json:"Packages"`
			} `json:"Results"`
		}
		if json.Unmarshal(r.Report, &raw) != nil {
			return false
		}
		type identity struct{ name, version string }
		have := map[identity]int{}
		for _, v := range items {
			have[identity{v.Name, v.Version}]++
		}
		for _, result := range raw.Results {
			if len(result.Packages) == 0 {
				return false
			}
			for _, p := range result.Packages {
				have[identity{p.Name, p.Version}]--
			}
		}
		for _, n := range have {
			if n != 0 {
				return false
			}
		}
	case "clair":
		var raw clairReport
		return json.Unmarshal(r.Report, &raw) == nil && len(raw.Packages) == len(items) && len(idx.byClair) == len(items)
	}
	return true
}

// The producer and the offline qualification reader enforce the same grammar.
// A digest alone cannot establish a package identity or an inventory count.
func decodeEngineInventory(b []byte, x *ImageEvidence) ([]component, componentIndex, error) {
	var items []component
	if x == nil || x.Packages < 1 || len(b) > maxSnapshotBytes || contextHash(b) != x.Inventory ||
		checkComplexity(b) != nil || json.Unmarshal(b, &items, json.RejectUnknownMembers(true)) != nil || len(items) != x.Packages {
		return nil, componentIndex{}, errProducer
	}
	idx, err := indexComponents(items)
	if err != nil {
		return nil, componentIndex{}, errProducer
	}
	return items, idx, nil
}

// EnginePackages rechecks an inventory against an authenticated coverage row.
// Its IDs are local to one engine and manifest. The caller verifies the signed
// policy, snapshot and originals before using this projection.
func EnginePackages(b []byte, row RunCoverage) (map[string]Software, error) {
	if row.Status != "complete" || row.Image == nil || row.Image.Manifest != row.Asset {
		return nil, errProducer
	}
	items, _, err := decodeEngineInventory(b, row.Image)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Software, len(items))
	for _, c := range items {
		out[c.ID] = Software{Type: c.Type, Name: c.Name, Version: c.Version}
	}
	return out, nil
}
