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
