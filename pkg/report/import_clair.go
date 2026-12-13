package report

import (
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
)

// ClairCore v1.5.48 VulnerabilityReport. The package in a vulnerability
// describes the advisory, not necessarily the actual installed binary.
// Only package_vulnerabilities establishes an installed association.
type clairReport struct {
	Hash     string `json:"manifest_hash"`
	Packages map[string]struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"packages"`
	Vulnerabilities map[string]struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Severity string `json:"normalized_severity"`
		Fix      string `json:"fixed_in_version"`
	} `json:"vulnerabilities"`
	Links map[string][]string `json:"package_vulnerabilities"`
}

func (idx componentIndex) clair(id string, data []byte, remaining int) ([]Observation, error) {
	var doc clairReport
	if json.Unmarshal(data, &doc) != nil || doc.Hash != id || len(doc.Packages) == 0 || doc.Links == nil || doc.Vulnerabilities == nil {
		return nil, errors.New("invalid Clair report or manifest mismatch")
	}
	for k, p := range doc.Packages {
		if !label(k) || k != p.ID || !label(p.Name) || !label(p.Version) {
			return nil, errors.New("invalid Clair package")
		}
	}
	for k, c := range idx.byClair {
		p, ok := doc.Packages[k]
		if !ok || p.Name != c.Name || p.Version != c.Version {
			return nil, errors.New("Clair inventory mismatch")
		}
	}
	seen := map[string]bool{}
	out := []Observation{}
	for _, key := range slices.Sorted(maps.Keys(doc.Links)) {
		c, mapped := idx.byClair[key]
		ids := doc.Links[key]
		if _, ok := doc.Packages[key]; !ok || ids == nil || (!mapped && len(ids) > 0) {
			return nil, errors.New("unmapped Clair association")
		}
		unique := map[string]bool{}
		for _, ref := range ids {
			v, ok := doc.Vulnerabilities[ref]
			if !ok || !label(ref) || v.ID != ref || !label(v.Name) || unique[ref] || len(out) >= remaining || (v.Fix != "" && !label(v.Fix)) {
				return nil, errors.New("invalid or excessive Clair advisory associations")
			}
			unique[ref], seen[ref] = true, true
			out = append(out, Observation{Advisory: v.Name, SourceAdvisory: v.Name, Component: c.ID, Installed: c.Version, Severity: v.Severity, Proposal: proposed(c, v.Fix)})
		}
	}
	if len(seen) != len(doc.Vulnerabilities) {
		return nil, errors.New("unlinked Clair advisory")
	}
	return out, nil
}
