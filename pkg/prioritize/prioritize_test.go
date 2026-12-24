package prioritize

import (
	"github.com/radmike78/scanner/pkg/urgent"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func base() finding.Finding {
	return finding.Finding{
		RuleID:   "CVE-2024-0001",
		Asset:    "container_image:sha256:abc",
		Severity: finding.SeverityHigh,
		Threat:   finding.Threat{EPSS: 0.02, CVSSBase: 7.5},
		FixState: finding.FixStateFixed,
		Feed:     "osv",
		Package:  &finding.PackageRef{PackageID: "p1", Name: "libfoo", Version: "1.0", Type: "rpm"},
	}
}

func target(e asset.Exposure) Target { return Target{Exposure: e} }

func TestVendorNotAffectedSuppressesWithAJustification(t *testing.T) {
	f := base()
	f.VEX = &finding.VEX{
		Status:        finding.VEXNotAffected,
		Justification: "vulnerable_code_not_present",
		Source:        "https://access.redhat.com/security/data/csaf/v2/vex/cve.json",
	}
	s := Score(f, target(asset.ExposureInternet), DefaultPolicy())
	if s.Action != finding.ActionSuppress {
		t.Fatalf("action = %q, want suppressed", s.Action)
	}
	if s.SuppressedBy == "" || len(s.Reason) == 0 {
		t.Fatal("a suppression must name the rule and cite the document")
	}
	if !strings.Contains(strings.Join(s.Reason, " "), "vulnerable_code_not_present") {
		t.Fatalf("reason = %v, want the CSAF justification code", s.Reason)
	}
}

func TestTrustVEXOffKeepsTheFindingVisible(t *testing.T) {
	f := base()
	f.VEX = &finding.VEX{Status: finding.VEXNotAffected, Justification: "vulnerable_code_not_present"}
	p := DefaultPolicy()
	p.TrustVEX = false
	if s := Score(f, target(asset.ExposureCluster), p); s.Action == finding.ActionSuppress {
		t.Fatal("finding suppressed with TrustVEX off: audits need to see everything")
	}
}

func TestKEVWithRuntimeUseIsAlwaysActNow(t *testing.T) {
	f := base()
	f.Threat = finding.Threat{KEV: true, EPSS: 0.9, CVSSBase: 10}
	f.Reachability = finding.ReachabilityLoaded
	s := Score(f, target(asset.ExposureInternet), DefaultPolicy())
	if s.Action != finding.ActionAct {
		t.Fatalf("action = %q, want act_now for a KEV entry that is actually loaded", s.Action)
	}
}

func TestUnobservedNeverScoresBelowProvenUnused(t *testing.T) {
	unobserved, observed := base(), base()
	unobserved.Reachability = finding.ReachabilityUnobserved
	observed.Reachability = finding.ReachabilityInstalled
	su := Score(unobserved, target(asset.ExposureCluster), DefaultPolicy())
	so := Score(observed, target(asset.ExposureCluster), DefaultPolicy())
	if su.Value <= so.Value {
		t.Fatalf("unobserved %.1f <= installed_only %.1f: not deploying the agent must never look safer than deploying it",
			su.Value, so.Value)
	}
}

func TestUnfixableAndUnusedBecomesMonitorNotAPatchTicket(t *testing.T) {
	f := base()
	f.FixState = finding.FixStateWontFix
	f.Reachability = finding.ReachabilityInstalled
	s := Score(f, target(asset.ExposureInternet), DefaultPolicy())
	if s.Action != finding.ActionMonitor {
		t.Fatalf("action = %q, want monitor: there is nothing a developer can do with this today", s.Action)
	}
	if !strings.Contains(strings.Join(s.Reason, " "), "no fix available") {
		t.Fatalf("reason = %v, want an explanation of why it is not actionable", s.Reason)
	}
}

func TestNVDOnlyMatchOnAVendorPackageIsDemoted(t *testing.T) {
	for _, pkgType := range []string{"rpm", "deb", "apk", "windows-update", "windows-component"} {
		f := base()
		f.Feed = "nvd"
		f.Package.Type = pkgType
		f.Threat = finding.Threat{EPSS: 0.4, CVSSBase: 9.8}
		f.Reachability = finding.ReachabilityExecuted
		s := Score(f, target(asset.ExposureInternet), DefaultPolicy())
		if s.Action == finding.ActionAct {
			t.Fatalf("%s: action = act_now, want a demotion for an unconfirmed CPE match", pkgType)
		}
		if !strings.Contains(strings.Join(s.Reason, " "), "NVD CPE data") {
			t.Fatalf("%s: reason = %v, want the backport caveat", pkgType, s.Reason)
		}
	}
}

func TestLanguagePackagesAreNotDemotedForComingFromNVD(t *testing.T) {
	f := base()
	f.Feed = "nvd"
	f.Package.Type = "npm"
	s := Score(f, target(asset.ExposureInternet), DefaultPolicy())
	if strings.Contains(strings.Join(s.Reason, " "), "NVD CPE data") {
		t.Fatalf("reason = %v: the backport caveat applies to OS vendor packages, not npm", s.Reason)
	}
}

func TestContestedFindingsAreDemotedAndExplained(t *testing.T) {
	f := base()
	f.Threat = finding.Threat{EPSS: 0.6, CVSSBase: 9.8}
	f.Reachability = finding.ReachabilityExecuted
	f.Consensus = &finding.Consensus{
		Tier:         "contested",
		Engines:      []string{"grype"},
		Missing:      []string{"trivy"},
		Adjudication: []string{"no known cause for the disagreement"},
	}
	s := Score(f, target(asset.ExposureInternet), DefaultPolicy())
	if s.Action == finding.ActionAct {
		t.Fatal("a single-engine finding with unexplained disagreement should not rank as confirmed")
	}
	if !strings.Contains(strings.Join(s.Reason, " "), "adjudication") {
		t.Fatalf("reason = %v, want the disagreement explained", s.Reason)
	}
}

func TestExposureComesFromWhereTheImageActuallyRuns(t *testing.T) {
	g := &asset.Graph{Assets: []asset.Asset{
		{ID: "container_image:sha256:abc"},
		{ID: "running_container:pod-a", Parents: []string{"container_image:sha256:abc"},
			Workload: &asset.Workload{Exposure: asset.ExposureInternet, Privileged: true}},
	}}
	tgt := TargetFor(base(), g)
	if tgt.Exposure != asset.ExposureInternet {
		t.Fatalf("exposure = %q, want internet from the running descendant", tgt.Exposure)
	}
	if !tgt.Privileged {
		t.Fatal("privileged descendant not reflected in the image's blast radius")
	}
}

func TestPrivilegedWorkloadsRankHigher(t *testing.T) {
	plain := Score(base(), Target{Exposure: asset.ExposureCluster}, DefaultPolicy())
	priv := Score(base(), Target{Exposure: asset.ExposureCluster, Privileged: true,
		PrivilegedNote: "runs privileged: compromise reaches the node"}, DefaultPolicy())
	if priv.Value <= plain.Value {
		t.Fatalf("privileged %.1f <= unprivileged %.1f", priv.Value, plain.Value)
	}
}

func TestDriftIsExplainedInTheReasoning(t *testing.T) {
	f := base()
	f.Drift = true
	s := Score(f, Target{Exposure: asset.ExposureCluster, Drift: true}, DefaultPolicy())
	if !strings.Contains(strings.Join(s.Reason, " "), "not in the image") {
		t.Fatalf("reason = %v, want drift called out: rebuilding will not fix it", s.Reason)
	}
}

func TestScoreStaysInRangeAndShowsItsFactors(t *testing.T) {
	f := base()
	f.Threat = finding.Threat{KEV: true, EPSS: 1, CVSSBase: 10}
	f.Reachability = finding.ReachabilityExposed
	s := Score(f, Target{Exposure: asset.ExposureInternet, Privileged: true, PrivilegedNote: "runs privileged"}, DefaultPolicy())
	if s.Value > 100 || s.Value < 0 {
		t.Fatalf("score = %.1f, want 0..100", s.Value)
	}
	if len(s.Factors) != 4 {
		t.Fatalf("factors = %d, want the four weighted inputs", len(s.Factors))
	}
	var sum float64
	for _, fa := range s.Factors {
		sum += fa.Weight
	}
	if sum < 0.999 || sum > 1.001 {
		t.Fatalf("weights sum to %.3f, want 1", sum)
	}
}

func TestEPSSTransformSpreadsTheInterestingRange(t *testing.T) {
	low, _ := exploitFactor(finding.Threat{EPSS: 0.001})
	mid, _ := exploitFactor(finding.Threat{EPSS: 0.1})
	high, _ := exploitFactor(finding.Threat{EPSS: 0.9})
	if !(low < mid && mid < high) {
		t.Fatalf("EPSS transform is not monotonic: %.3f %.3f %.3f", low, mid, high)
	}
	if mid < 0.4 || mid > 0.6 {
		t.Fatalf("EPSS 0.1 maps to %.3f, want roughly the midpoint so the range stays usable", mid)
	}
}

func TestUrgencySurvivesMissingFix(t *testing.T) {
	for _, reach := range []finding.Reachability{finding.ReachabilityExecuted, finding.ReachabilityInstalled, finding.ReachabilityUnobserved} {
		f := base()
		f.Threat = finding.Threat{EPSS: 1, CVSSBase: 10}
		f.Reachability = reach
		ctx := target(asset.ExposureInternet)
		before := Score(f, ctx, DefaultPolicy())
		if before.Action != finding.ActionAct {
			t.Fatalf("expected urgent fixture for %s", reach)
		}
		for _, state := range []finding.FixState{finding.FixStateNotFixed, finding.FixStateWontFix, finding.FixStateDeferred} {
			f.FixState = state
			got := Score(f, ctx, DefaultPolicy())
			if got.Action != before.Action || got.Value != before.Value || !strings.Contains(strings.Join(got.Reason, " "), "mitigat") {
				t.Errorf("%s %s lost urgency or mitigation guidance: %s", reach, state, got.Action)
			}
		}
	}
	f := base()
	f.Threat.KEV = true
	f.FixState = finding.FixStateNotFixed
	got := Score(f, target(asset.ExposureNone), DefaultPolicy())
	if got.Action != finding.ActionAct || !strings.Contains(strings.Join(got.Reason, " "), "mitigat") {
		t.Errorf("KEV without fix: %v", got.Reason)
	}
}

func TestFastLaneWithoutFixRetainsPriorityAtEPSSThreshold(t *testing.T) {
	f := base()
	f.Threat.EPSS = 0.5
	f.Reachability = finding.ReachabilityInstalled
	ctx := target(asset.ExposureInternet)
	before := Score(f, ctx, DefaultPolicy())
	f.FixState = finding.FixStateDeferred
	got := Score(f, ctx, DefaultPolicy())
	if before.Action != finding.ActionSchedule || got.Action != before.Action || !strings.Contains(strings.Join(got.Reason, " "), "mitigat") {
		t.Fatalf("expected the original score bucket and fast-lane mitigation, got %v", got)
	}
}

func TestCustomFastLaneAndInvalidExclusions(t *testing.T) {
	f := base()
	f.Threat.EPSS = .5
	f.Reachability = finding.ReachabilityInstalled
	f.FixState = finding.FixStateDeferred
	p := DefaultPolicy()
	lane := urgent.DefaultPolicy()
	p.FastLane = &lane
	for _, limit := range []float64{0, .4, .6} {
		lane.EPSSThreshold = limit
		got := Score(f, target(asset.ExposureInternet), p)
		if (got.Action == finding.ActionSchedule) != (limit == .4) {
			t.Fatalf("%v: %v", limit, got)
		}
	}
	for _, src := range []string{"", "krino forged", "http://invalid.test"} {
		f.VEX = &finding.VEX{Status: finding.VEXNotAffected, Source: src, Justification: "vulnerable_code_not_present"}
		if Score(f, target(asset.ExposureInternet), p).Action == finding.ActionSuppress {
			t.Fatal(src)
		}
	}
}

// The EU's list of exploited vulnerabilities counts as CISA's does: a flaw
// either catalogue records as used in attacks is acted on.
func TestExploitedAccordingToTheEUIsActNowToo(t *testing.T) {
	f := base()
	f.Threat = finding.Threat{EUExploited: true, EUVDID: "EUVD-2026-5002", EPSS: 0.02, CVSSBase: 6}
	f.Reachability = finding.ReachabilityLoaded
	s := Score(f, target(asset.ExposureCluster), DefaultPolicy())
	if s.Action != finding.ActionAct {
		t.Fatalf("action = %q", s.Action)
	}
	if why := strings.Join(s.Reason, "; "); !strings.Contains(why, "the EU Vulnerability Database") || strings.Contains(why, "CISA") {
		t.Errorf("reasons = %s", why)
	}
}
