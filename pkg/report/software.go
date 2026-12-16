package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"slices"
	"time"
)

// SoftwareReview is the bounded content signed by a separate reviewer.
// Observations are already adjudicated against one inventory. They never
// constitute a complete engine run or authorize a change to the workload.
type SoftwareReview struct {
	Schema       string          `json:"schema"`
	Tenant       string          `json:"tenant"`
	Baseline     string          `json:"baseline"`
	Previous     string          `json:"previous"`
	PreviousSHA  string          `json:"previous_sha256"`
	Application  string          `json:"application"`
	Artifact     string          `json:"artifact"`
	Issued       time.Time       `json:"issued_at"`
	Expires      time.Time       `json:"expires_at"`
	Feed         string          `json:"feed_sha256"`
	Source       string          `json:"source"`
	Observations []Observation   `json:"observations"`
	Lifecycle    []SupportWindow `json:"lifecycle,omitempty"`
}

type SupportWindow struct {
	Component string `json:"component"`
	End       string `json:"support_ends"`
	Reference string `json:"reference"`
}

type SoftwareNotice struct {
	Identity
	Change    string `json:"change"`
	Action    string `json:"action,omitempty"`
	FixPath   string `json:"reported_fix_path,omitempty"`
	Reference string `json:"evidence_ref,omitempty"`
}

// SoftwareProof is only attached after verifying the retained signature,
// previous input, normalized worker output and current database watermark.
type SoftwareProof struct {
	Job       string           `json:"job"`
	Previous  string           `json:"previous"`
	Approval  string           `json:"approval_sha256"`
	Reviewer  string           `json:"reviewer_spki_sha256"`
	Expires   time.Time        `json:"expires_at"`
	Lifecycle []SupportWindow  `json:"lifecycle,omitempty"`
	Notices   []SoftwareNotice `json:"notices"`
}

func proposedFix(f Instance) (string, string) {
	if f.Proposal != "" && !f.Conflict && len(f.Evidence) == 1 {
		e := f.Evidence[0]
		if e.Disposition == "affected" && e.Context != nil && e.Context.Advisory != nil {
			return e.Context.Advisory.Fix, e.Context.Advisory.Reference
		}
	}
	return "", ""
}

// ReviewSoftware deterministically materializes a partial result from saved
// originals. Callers verify the approval signature and tenant before use.
func ReviewSoftware(previous []byte, a SoftwareReview, now time.Time) ([]byte, *Portfolio, []SoftwareNotice, error) {
	bad := func() ([]byte, *Portfolio, []SoftwareNotice, error) { return nil, nil, nil, invalidExternal }
	if a.Schema != "krino.software-review/v1" || a.PreviousSHA != fmt.Sprintf("%x", sha256.Sum256(previous)) || !imageHash(a.Feed) || !label(a.Source) || a.Issued.After(now) || !now.Before(a.Expires) || a.Expires.Sub(a.Issued) > 24*time.Hour || a.Observations == nil || len(a.Observations) > 2000 {
		return bad()
	}
	old, err := ReadFiles(previous)
	if err != nil || old.Application != a.Application || old.Artifact != a.Artifact || len(old.Sources) != 3 || !old.Captured.Before(a.Issued) {
		return bad()
	}
	ids := map[string]bool{}
	for _, item := range old.Inventory.Packages {
		ids[item.ID] = true
	}
	for _, window := range a.Lifecycle {
		if !ids[window.Component] || !label(window.Reference) {
			return bad()
		}
		delete(ids, window.Component)
		if _, err := time.Parse(time.DateOnly, window.End); err != nil {
			return bad()
		}
	}
	// Avoid conflicting duplicate decisions from one reviewer and never
	// promote fixed/suppressed declarations to closure.
	type key struct{ ID, Advisory string }
	seen := map[key]bool{}
	for _, o := range a.Observations {
		k := key{o.Component, o.Advisory}
		if seen[k] || !slices.Contains([]string{"affected", "unknown", "under_investigation"}, o.Disposition) {
			return bad()
		}
		seen[k] = true
	}
	raw, err := json.Marshal(struct {
		Asset        string        `json:"asset"`
		Observations []Observation `json:"observations"`
	}{a.Artifact, a.Observations}, json.Deterministic(true))
	if err != nil {
		return bad()
	}
	doc := resultDocument{Schema: "krino.results/v1", Captured: a.Issued, Assets: []resultAsset{{
		ID: a.Artifact, App: a.Application, InventoryAt: old.Inventory.Captured, Documents: old.Documents,
		Runs: []resultRun{{Engine: "krino", Status: "partial", Version: a.Schema, Feed: a.Feed, Lineage: a.Source, Report: raw}},
	}}}
	update, err := json.Marshal(doc, json.Deterministic(true))
	if err != nil {
		return bad()
	}
	p, err := ReassessFiles(previous, update, now)
	if err != nil {
		return bad()
	}
	var buf bytes.Buffer
	if _, err = ImportResults(bytes.NewReader(previous), &buf); err != nil {
		return bad()
	}
	prior, err := ReadPortfolio(&buf, false, "")
	if err != nil {
		return bad()
	}
	index := map[Identity]Instance{}
	for _, f := range prior.Findings {
		index[f.Identity] = f
	}
	notices := []SoftwareNotice{}
	for _, f := range p.Findings {
		was, exists := index[f.Identity]
		if !exists {
			notices = append(notices, SoftwareNotice{Identity: f.Identity, Change: "new_observation"})
		} else if was.Risk.Level != f.Risk.Level {
			notices = append(notices, SoftwareNotice{Identity: f.Identity, Change: "priority_changed"})
		}
		path, ref := proposedFix(f)
		priorPath, _ := proposedFix(was)
		newlySupported := (path == "vendor_patch" || path == "vendor_backport") && path != priorPath
		if !f.Conflict && f.Proposal != "" && (!exists || f.Proposal != was.Proposal || was.Conflict || newlySupported) {
			notices = append(notices, SoftwareNotice{Identity: f.Identity, Change: "new_proposal", Action: f.Proposal, FixPath: path, Reference: ref})
		}
	}
	return update, p, notices, nil
}

// ReviewSubject binds console operations to a specific observation and proposal.
func ReviewSubject(f Instance) string {
	data, _ := json.Marshal(struct {
		ID       Identity
		Proposal string
	}{f.Identity, f.Proposal})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
