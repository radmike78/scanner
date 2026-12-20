package automation

import (
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func TestImageThresholds(t *testing.T) {
	l := map[string]int{"ready_us": 2, "latency_us": 3, "min_requests_s": 4, "wall_ms": 5}
	p := imageProbe{Ready: 2, Latency: 3, Rate: 4, Wall: 5, Release: "1.0", Prediction: "high", Storage: "ephemeral", UID: 65532, Transactions: 20, Authorization: "401/403"}
	if !p.passes(l) {
		t.Fatal("boundary rejected")
	}
	for _, bad := range []func(*imageProbe){func(v *imageProbe) { v.Rate-- }, func(v *imageProbe) { v.Wall++ }, func(v *imageProbe) { v.UID = 0 }, func(v *imageProbe) { v.Prediction = "low" }, func(v *imageProbe) { v.Authorization = "" }, func(v *imageProbe) { v.Transactions-- }} {
		v := p
		bad(&v)
		v.Passed = true
		if v.passes(l) {
			t.Fatal("trusted supplied pass flag")
		}
	}
}

func TestImageClaimsNoImpliedFix(t *testing.T) {
	v := vendorDecision{Component: "app", CVE: "advisory", Scope: report.PackageScope{Ecosystem: "deb", Distribution: "debian", Platform: "linux/amd64", Stream: "13"}}
	f := report.Instance{Identity: report.Identity{Advisory: v.CVE, Component: v.Component, Installed: "2"}}
	for _, engine := range []string{"krino", "trivy", "grype", "clair"} {
		f.Evidence = append(f.Evidence, report.Evidence{Engine: engine, Disposition: "fixed", Status: "complete", Package: &v.Scope})
	}
	check := func(version, want string) {
		p := report.Portfolio{Findings: []report.Instance{f}}
		got, err := imageClaims(&p, v, version)
		if err != nil || consensus(got[issueKey{v.CVE, v.Component}], 4) != want {
			t.Fatalf("expected %s, got %v", want, got)
		}
	}
	check("1", "unknown")
	check("2", "fixed")
	f.Evidence[0].Disposition = "affected"
	check("2", "disputed")
	f.Evidence = f.Evidence[1:]
	check("2", "unknown")
}

func TestIncompleteTrialCannotAdvance(t *testing.T) {
	var d packet
	for _, entry := range []struct {
		qualified         bool
		release, approver string
	}{
		{false, "release", ""}, {false, "", "human"}, {true, "recorder", ""}, {true, "assessor", ""},
	} {
		r := ImageReview{Qualified: entry.qualified}
		if d.decision(&r, "recorder", "assessor", entry.release, entry.approver, time.Now()) == nil || r.Approved || r.Signed {
			t.Fatal("invalid trust transition")
		}
	}
	r := ImageReview{Qualified: true}
	if d.decision(&r, "recorder", "assessor", "", "", time.Now()) != nil || r.Approved || r.Signed || len(r.Holds) != 1 {
		t.Fatal("qualification cannot approve")
	}
}

func TestBothDecisionsRequired(t *testing.T) {
	now := time.Now().UTC()
	scope := report.PackageScope{Ecosystem: "python", Stream: "3.24", Distribution: "alpine", Platform: "linux/amd64"}
	v := vendorDecision{Component: "one", Scope: scope, Reference: "test", Installed: "1", Candidate: "2", CVE: "A", Issued: now, Expires: now.Add(time.Hour)}
	other := v
	other.Component = "two"
	other.CVE = "B"
	other.Expires = now.Add(time.Minute)
	targets := map[string]string{"python:one": "A", "python:two": "B"}
	r := imageReceipt{Family: "alpine", Platform: scope.Platform, Changes: map[string][]string{"python:one": {"1", "2"}, "python:two": {"1", "2"}}}
	a := imageAssessment{Vendor: v, Issued: now, Expires: v.Expires, Additional: []vendorDecision{other}}
	if all, expiry := a.decisions(r, targets, now); len(all) != 2 || !expiry.Equal(other.Expires) {
		t.Fatal(all, expiry)
	}
	if d, _ := a.decisions(r, targets, other.Expires); d != nil {
		t.Fatal("expired decision")
	}
	if d, _ := a.decisions(r, nil, now); d != nil {
		t.Fatal("legacy permit expanded")
	}
	for _, bad := range []vendorDecision{v, {}, other} {
		if bad.Component == "two" {
			bad.CVE = "substituted"
		}
		a.Additional = []vendorDecision{bad}
		if d, _ := a.decisions(r, targets, now); d != nil {
			t.Fatal("unexpected decision")
		}
	}
	a.Additional = nil
	if d, _ := a.decisions(r, targets, now); d != nil {
		t.Fatal("missing decision")
	}
}

func TestCoordinatedVerdict(t *testing.T) {
	x, y := issueKey{"A", "python:one"}, issueKey{"B", "python:two"}
	all := func(s string) map[string]string {
		return map[string]string{"krino": s, "clair": s, "trivy": s, "grype": s}
	}
	for _, test := range []string{"ok", "missing", "disagreement", "recovery", "unapproved", "new"} {
		t.Run(test, func(t *testing.T) {
			sets := [3]observationSet{{x: all("affected"), y: all("affected")}, {x: all("fixed"), y: all("fixed")}, {x: all("affected"), y: all("affected")}}
			targets := map[issueKey]fixDecision{x: {fixed: true}, y: {fixed: true}}
			switch test {
			case "missing":
				delete(sets[1][y], "grype")
			case "disagreement":
				sets[1][y]["clair"] = "affected"
			case "recovery":
				delete(sets[2], y)
			case "unapproved":
				targets[x] = fixDecision{}
			case "new":
				sets[1][issueKey{"C", "other"}] = all("affected")
			}
			q := Qualification{Recovery: true}
			q.classifyIssues(sets, 4, targets)
			if (q.Classification == "remediated" && q.Recovery && len(q.Holds) == 0) != (test == "ok") {
				t.Fatalf("%+v", q)
			}
		})
	}
}

func TestFourRuntimeObservations(t *testing.T) {
	old := map[string]string{"requests": "2.32.3", "certifi": "2024.6.2", "idna": "3.10", "urllib3": "2.5.0", "charset-normalizer": "3.4.2"}
	next := map[string]string{"requests": "2.32.4", "certifi": "2026.11.20", "idna": "3.10", "urllib3": "2.5.0", "charset-normalizer": "3.4.2"}
	a := imageProbe{Installed: old, Bundle: oldBundle, Utils: "1e2402e8dabf0dade4b5a32217342487e7429378901c7284b184b990373ef02c", Withdrawn: []string{"86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b", "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a"}}
	b := imageProbe{Installed: next, Bundle: newBundle, Utils: "5aa53ceab677c2f842fad42359c8ed1ff1c4299c1607789609957a496e4311d4", Withdrawn: []string{}}
	tests := map[string]imageProbe{"original": a, "candidate": b, "restart": b, "recovery": a}
	if !runtimeMatches(tests, old, next) {
		t.Fatal("rejected pinned trial")
	}
	for _, mutate := range []func(*imageProbe){func(x *imageProbe) { x.Installed = old }, func(x *imageProbe) { x.Utils = a.Utils }, func(x *imageProbe) { x.Bundle = a.Bundle }, func(x *imageProbe) { x.Withdrawn = nil }, func(x *imageProbe) { x.Withdrawn = a.Withdrawn }} {
		v := b
		mutate(&v)
		tests["restart"] = v
		if runtimeMatches(tests, old, next) {
			t.Fatal("restart mismatch")
		}
	}
	tests["restart"] = b
	tests["recovery"] = b
	if runtimeMatches(tests, old, next) {
		t.Fatal("false recovery")
	}
}
