package automation

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// Inspect is a read-only replay. It never confers permit or execution
// authority, and recomputes the checks rather than trusting a verdict.
func Inspect(raw []byte) (Rehearsal, error) {
	var observed observations
	if len(raw) > 4096 || json.Unmarshal(raw, &observed, json.RejectUnknownMembers(true)) != nil || observed.Suite != suite || !hash.MatchString(observed.Request) || len(observed.Probes) != 3 || len(observed.Events) != 3 {
		return Rehearsal{}, errors.New("invalid lab observations")
	}
	result := Rehearsal{State: "unverified_replay", Run: observed, Failed: assess(observed, observed.Request)}
	if len(result.Failed) > 0 {
		result.State = "blocked"
	}
	return result, nil
}

// Portfolio only represents the two explicitly pinned root withdrawals.
// Undated replays use the published lab review day as the historical
// reference epoch. Never refresh a pinned advisory when rendering a report.
func (r Rehearsal) Portfolio(n int) (*report.Portfolio, error) {
	if n < 0 || n >= 3 || len(r.Run.Probes) != 3 || len(r.Run.Events) != 3 {
		return nil, errors.New("phase unavailable")
	}
	b, e := r.Run.Probes[n], r.Run.Events[n]
	for _, issue := range assess(r.Run, r.Run.Request) {
		switch issue {
		case "candidate service health", "candidate configuration", "candidate CA bundle API", "candidate dependencies", "performance regression", "candidate latency":
		default:
			return nil, errors.New("incomplete or inconsistent lab evidence")
		}
	}
	// Day precision, from deploy/automation/lab/README.md. The observations
	// file alone supplies no authenticated worker or acquisition time.
	reviewed := time.Date(2026, time.December, 15, 0, 0, 0, 0, time.UTC)
	asOf := r.Finished.UTC()
	feed := "Two pinned trust withdrawals only · reviewed " + reviewed.Format(time.DateOnly)
	if asOf.IsZero() {
		asOf = reviewed
		feed += " · Unverified replay · capture field is the review day, execution time unknown"
	} else if asOf.Before(reviewed) {
		return nil, errors.New("lab result predates the pinned advisory review")
	}
	observationsJSON, err := json.Marshal(r.Run)
	if err != nil {
		return nil, err
	}
	findings := []report.Observation{}
	scope := &report.PackageScope{Ecosystem: "pypi", Distribution: "linux", Platform: "linux/amd64", Stream: "cpython-3.12"}
	for _, id := range b.Advisories {
		source := "GHSA-248v-346w-9cwc"
		severity, cwe := "low", ""
		effect := "The bundle retains the withdrawn GLOBALTRUST 2020 root. Confirm which clients use this store."
		if id == "CVE-2026-144304" {
			source, severity, cwe = "GHSA-6q48-6c7w-9gw2", "critical", "CWE-295"
			effect = "The bundle trusts emSign ECC Root CA - G3. Clients using this trust path could accept an impersonated peer. No compromise was observed by this check."
		}
		facts := &report.AdvisoryFacts{Reference: "https://github.com/advisories/" + source, Observed: reviewed, CWE: cwe, Fix: "upgrade"}
		findings = append(findings, report.Observation{Advisory: id, SourceAdvisory: source, Component: "certifi", Installed: b.Version, Disposition: "affected", Severity: severity, Impact: effect, Package: scope, Proposal: "certifi=2026.11.20", Context: &report.RiskContext{Advisory: facts, Exposure: "isolated", Runtime: "loaded"}})
	}
	type object = map[string]any
	runs := []object{{"engine": "root-policy", "version": suite, "source_sha256": digest(observationsJSON), "feed": feed, "status": "complete", "observations": findings}}
	engines := []string{"root-policy", "krino", "trivy", "grype", "clair"}
	for _, name := range engines[1:] {
		runs = append(runs, object{"engine": name, "status": "not_selected", "observations": []report.Observation{}})
	}
	snap := object{"schema": "krino.snapshot/v1", "captured_at": asOf, "assets": []object{{"id": "disposable-python-" + e.Phase, "kind": "application", "application": "TLS client lab", "runs": runs, "expected": engines}}}
	raw, err := json.Marshal(snap, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return report.ReadPortfolio(bytes.NewReader(raw), false, "")
}
