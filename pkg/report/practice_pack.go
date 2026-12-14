package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"time"
)

type PackApproval struct {
	Reviewer string    `json:"reviewer"`
	License  string    `json:"license_ref"`
	Revision string    `json:"revision"`
	Hash     string    `json:"pack_sha256"`
	Signer   string    `json:"key_sha256"`
	Checked  time.Time `json:"checked_at"`
	Expires  time.Time `json:"expires_at"`
}
type practicePack struct {
	Schema        string              `json:"schema"`
	CatalogHash   string              `json:"catalog_sha256,omitempty"`
	Verifications []verification      `json:"verifications,omitempty"`
	Snapshot      string              `json:"snapshot_sha256"`
	Reviewer      string              `json:"reviewer"`
	License       string              `json:"license_ref"`
	Revision      string              `json:"revision"`
	Starts        time.Time           `json:"valid_from"`
	Expires       time.Time           `json:"expires_at"`
	Rules         []PracticeRule      `json:"rules"`
	Exceptions    []practiceException `json:"exceptions"`
}
type verification struct {
	Asset     string `json:"asset"`
	Rule      string `json:"rule_id"`
	Revision  string `json:"revision"`
	Observed  string `json:"observed"`
	Reference string `json:"evidence_sha256"`
}
type practiceException struct {
	Asset     string `json:"asset"`
	Rule      string `json:"rule_id"`
	Revision  string `json:"revision"`
	Control   string `json:"compensating_control"`
	Reference string `json:"evidence_sha256"`
}

func (r PracticeRule) valid() bool {
	if !strings.HasPrefix(r.ID, "org.") || !engineName.MatchString(r.ID) || !slices.Contains(categories, r.Category) || !evidenceName.MatchString(r.Evidence) ||
		r.When != "" && !evidenceName.MatchString(r.When) || !slices.Contains([]string{"true", "false", "manual"}, r.Expect) ||
		!slices.Contains([]string{"mandatory", "conditional", "optional", "unsupported"}, r.Requirement) ||
		!slices.Contains([]string{"low", "medium", "high"}, r.Severity) || !slices.Contains([]string{"low", "medium", "high"}, r.Confidence) ||
		len(r.Technologies) == 0 || len(r.Technologies) > 12 || r.MinMajor < 0 || r.MaxMajor < 0 || r.MinMajor > 999999 || r.MaxMajor > 999999 || r.MaxMajor != 0 && r.MinMajor > r.MaxMajor ||
		!optionalLabel(r.Architecture) || !slices.Contains([]string{"", "test", "production", "development"}, r.Environment) || !slices.Contains([]string{"", "low", "standard", "high", "critical"}, r.Criticality) {
		return false
	}
	for _, v := range r.Technologies {
		if !engineName.MatchString(v) {
			return false
		}
	}
	for _, v := range []string{r.Revision, r.Title, r.Description, r.Consequence, r.Action, r.Impact, r.Verify, r.Mapping, r.Exception, r.Source.Publisher, r.Source.Revision, r.Source.Reference} {
		if !label(v) {
			return false
		}
	}
	return true
}

// ApplyPracticePack admits inert organization rules using a separately trusted
// signer. Waivers are restricted to this snapshot and the signed validity
// window. An imported evidence document cannot authorize an exception.
func (p *Portfolio) ApplyPracticePack(document, signature, key io.Reader, now time.Time) error {
	raw, fp, err := authenticate(document, signature, key, 128<<10)
	if err != nil {
		return err
	}
	var pack practicePack
	if p.Practices == nil || p.Practices.Approval != nil || p.History != nil || p.Authentication != nil && fp == p.Authentication.KeyDigest ||
		checkComplexity(raw) != nil || json.Unmarshal(raw, &pack, json.RejectUnknownMembers(true)) != nil ||
		pack.Schema != "krino.practice-pack/v1" || !label(pack.Reviewer) || !label(pack.License) || !label(pack.Revision) ||
		pack.Starts.IsZero() || now.Before(pack.Starts) || !now.Before(pack.Expires) || p.Captured.After(now) ||
		len(pack.Rules) > 32 || len(pack.Exceptions) > 128 || len(pack.Verifications) > 128 || len(pack.Rules)+len(pack.Exceptions)+len(pack.Verifications) == 0 ||
		pack.CatalogHash != "" && pack.CatalogHash != p.Practices.CatalogHash ||
		len(pack.Verifications) > 0 && (p.Authentication == nil || !now.Before(p.Authentication.ValidUntil) || pack.CatalogHash == "" || pack.Snapshot != p.Digest) ||
		(len(pack.Exceptions) > 0 || pack.Snapshot != "") && pack.Snapshot != p.Digest {
		return invalidPractice
	}
	seen := map[string]bool{}
	rules := practiceRules(!p.Practices.Archived)
	for _, rule := range pack.Rules {
		if !rule.valid() || seen[rule.ID] {
			return invalidPractice
		}
		seen[rule.ID] = true
		rule.Source.Publisher = "Organization · " + rule.Source.Publisher
		rules = append(rules, rule)
	}
	out, err := p.evaluatePractices(rules, p.Practices.Profile)
	if err != nil {
		return err
	}
	out.Version, out.Archived = p.Practices.Version, p.Practices.Archived
	for _, proof := range pack.Verifications {
		if !validDigest(proof.Reference) || proof.Reference == p.Digest || strings.HasPrefix(proof.Rule, "control/") {
			return invalidPractice
		}
		found := false
		for i := range out.Results {
			v := &out.Results[i]
			if v.Asset != proof.Asset || v.Rule.ID != proof.Rule {
				continue
			}
			if v.Verification != "" || v.Conflict || !slices.Contains([]string{"pass", "fail", "warning"}, v.Status) || proof.Revision != v.Rule.Revision || proof.Observed != v.Observed {
				return invalidPractice
			}
			v.Verification = proof.Reference
			v.EvidenceClass = "Independent signer confirmation · " + v.EvidenceClass
			found = true
		}
		if !found {
			return invalidPractice
		}
	}
	out.Approval = &PackApproval{Reviewer: pack.Reviewer, License: pack.License, Revision: pack.Revision, Hash: fmt.Sprintf("%x", sha256.Sum256(raw)), Signer: fp, Checked: now, Expires: pack.Expires}
	for _, ex := range pack.Exceptions {
		if !label(ex.Control) || !validDigest(ex.Reference) || strings.HasPrefix(ex.Rule, "control/") {
			return invalidPractice
		}
		found := false
		for i := range out.Results {
			v := &out.Results[i]
			if v.Asset != ex.Asset || v.Rule.ID != ex.Rule || v.Rule.Revision != ex.Revision {
				continue
			}
			if v.Conflict || v.Status != "fail" && v.Status != "warning" {
				return invalidPractice
			}
			v.Exception = v.Status + " · " + ex.Control + " · evidence SHA-256 " + ex.Reference
			v.Status = "approved_exception"
			v.Priority = "Monitor"
			found = true
		}
		if !found {
			return invalidPractice
		}
	}
	if len(pack.Exceptions) > 0 {
		out.summarize()
	}
	p.Practices = out
	return nil
}

type PracticeDelta struct {
	App    string `json:"application"`
	Asset  string `json:"asset"`
	ID     string `json:"rule_id"`
	Before string `json:"before"`
	After  string `json:"after"`
	Change string `json:"change"`
}

func practiceChanges(previous, current *Practices) []PracticeDelta {
	if previous == nil || current == nil {
		return nil
	}
	index := map[[4]string]PracticeResult{}
	key := func(r PracticeResult) [4]string { return [4]string{r.App, r.Asset, r.Technology, r.Rule.ID} }
	for _, v := range previous.Results {
		index[key(v)] = v
	}
	var changes []PracticeDelta
	describe := func(r PracticeResult) string {
		if r.Rule.ID == "" {
			return "absent"
		}
		return strings.TrimSpace(r.Status + " · " + r.Observed + " · " + r.Version + " · " + r.Context + " · owner " + r.Owner + " · revision " + r.Rule.Revision + " · " + r.Rule.Source.Revision + " " + r.Exception + " " + r.EvidenceClass + " " + r.Verification)
	}
	for _, v := range current.Results {
		b, ok := index[key(v)]
		delete(index, key(v))
		label := "changed"
		switch {
		case !ok:
			label = "new"
		case !reflect.DeepEqual(b.Rule, v.Rule):
			label = "rule_changed"
		case b.Status == "approved_exception" || v.Status == "approved_exception":
			if describe(b) == describe(v) {
				continue
			}
			label = "exception_changed"
		case b.EvidenceClass != v.EvidenceClass || b.Verification != v.Verification:
			label = "evidence_changed"
		case b.Conflict != v.Conflict:
			label = "guidance_changed"
		case b.Status == v.Status && b.Observed == v.Observed && b.Context == v.Context && b.Version == v.Version && b.Owner == v.Owner:
			continue
		case (b.Status == "fail" || b.Status == "warning") && v.Status == "pass" && !v.Conflict:
			label = "observed_resolved"
		case v.Status == "fail" || v.Status == "warning":
			label = "new_or_changed_finding"
		}
		changes = append(changes, PracticeDelta{v.App, v.Asset, v.Rule.ID, describe(b), describe(v), label})
	}
	for _, v := range previous.Results {
		if _, ok := index[key(v)]; ok {
			changes = append(changes, PracticeDelta{v.App, v.Asset, v.Rule.ID, describe(v), "absent", "no_longer_assessed"})
		}
	}
	return changes
}

// ReplayPractices selects a compiled catalog for analysis before applying
// signatures or comparisons. Snapshot input cannot select an older catalog.
func (p *Portfolio) ReplayPractices(version string) error {
	if p.Practices == nil || p.History != nil || p.Practices.Approval != nil || version != practiceVersion && version != legacyCatalog {
		return invalidPractice
	}
	out, err := p.evaluatePractices(practiceRules(version == practiceVersion), p.Practices.Profile)
	if err != nil {
		return err
	}
	out.Version, out.Archived = version, version == legacyCatalog
	p.Practices = out
	return nil
}
