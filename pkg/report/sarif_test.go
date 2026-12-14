package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
)

func f(rule string, action finding.Action, sev finding.Severity) finding.Finding {
	return finding.Finding{
		ID: rule, RuleID: rule, Category: finding.CategoryVulnerability,
		Asset: "container_image:sha256:abc", Severity: sev,
		Package: &finding.PackageRef{PackageID: "p1", Name: "libfoo", Version: "1.0", Type: "rpm"},
		Score:   &finding.Score{Value: 80, Action: action, Reason: []string{"because"}},
	}
}

func TestSARIFLevelFollowsTheActionNotTheSeverity(t *testing.T) {
	s := BuildSARIF([]finding.Finding{
		f("CVE-1", finding.ActionMonitor, finding.SeverityCritical),
		f("CVE-2", finding.ActionAct, finding.SeverityLow),
	}, "test")
	got := map[string]string{}
	for _, r := range s.Runs[0].Results {
		got[r.RuleID] = r.Level
	}
	if got["CVE-1"] != "note" {
		t.Fatalf("critical-but-unused level = %q, want note: CI should not fail on code that never runs", got["CVE-1"])
	}
	if got["CVE-2"] != "error" {
		t.Fatalf("act-now level = %q, want error", got["CVE-2"])
	}
}

func TestSuppressedFindingsStayInTheFileWithTheirJustification(t *testing.T) {
	sup := f("CVE-3", finding.ActionSuppress, finding.SeverityHigh)
	sup.Score.SuppressedBy = "vex/not_affected"
	sup.VEX = &finding.VEX{Status: finding.VEXNotAffected, Justification: "vulnerable_code_not_present"}

	s := BuildSARIF([]finding.Finding{sup}, "test")
	r := s.Runs[0].Results[0]
	if len(r.Suppressions) != 1 {
		t.Fatal("suppressed finding has no suppression record: hiding without an audit trail is what people complain about")
	}
	if !strings.Contains(r.Suppressions[0].Justification, "vulnerable_code_not_present") {
		t.Fatalf("justification = %q, want the CSAF code", r.Suppressions[0].Justification)
	}
}

func TestSARIFCarriesScoringAndEvidenceInProperties(t *testing.T) {
	fi := f("CVE-4", finding.ActionAct, finding.SeverityHigh)
	fi.Reachability = finding.ReachabilityExposed
	fi.Evidence = []finding.Evidence{{Kind: finding.EvidenceListening, Process: "/usr/bin/java", Port: 8443, Count: 3}}
	fi.Score.Factors = []finding.Factor{{Name: "exploit", Value: 1, Weight: 0.35}}

	raw, err := json.Marshal(BuildSARIF([]finding.Finding{fi}, "test"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"runtimeEvidence", "scoreFactors", "reachability", "network_exposed"} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("SARIF output is missing %q: the reasoning has to travel with the finding", want)
		}
	}
}

func TestFingerprintsAreStableAcrossScans(t *testing.T) {
	a := BuildSARIF([]finding.Finding{f("CVE-5", finding.ActionAct, finding.SeverityHigh)}, "test")
	b := BuildSARIF([]finding.Finding{f("CVE-5", finding.ActionSchedule, finding.SeverityHigh)}, "test")
	if a.Runs[0].Results[0].Fingerprints["krinoKey/v1"] != b.Runs[0].Results[0].Fingerprints["krinoKey/v1"] {
		t.Fatal("fingerprint changed with the score: consumers use it to track one finding over time")
	}
}

func TestTextReportLeadsWithWhatToActOn(t *testing.T) {
	var buf bytes.Buffer
	fs := []finding.Finding{
		f("CVE-6", finding.ActionAct, finding.SeverityHigh),
		f("CVE-7", finding.ActionMonitor, finding.SeverityCritical),
	}
	cov := map[string]correlate.Coverage{"container_image:sha256:abc": {Observed: true, Lossy: true}}
	if err := WriteText(&buf, Input{Findings: fs, Coverage: cov}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, "2 findings — 1 to act on now") {
		t.Fatalf("report starts with %q, want the actionable count first", strings.SplitN(out, "\n", 2)[0])
	}
	if !strings.Contains(out, "incomplete") {
		t.Fatal("report does not warn that the runtime data was lossy")
	}
}

func TestSummarizeCountsUnobservedFindings(t *testing.T) {
	fi := f("CVE-8", finding.ActionSchedule, finding.SeverityHigh)
	fi.Reachability = finding.ReachabilityUnobserved
	if got := Summarize([]finding.Finding{fi}).Unobserved; got != 1 {
		t.Fatalf("unobserved = %d, want 1: coverage gaps bound how much the ranking can be trusted", got)
	}
}

func TestPortfolioSARIF(t *testing.T) {
	_, p := importSample(t)
	data := export(t, p, "sarif")
	var doc SARIF
	if err := json.Unmarshal([]byte(data), &doc); err != nil || len(doc.Runs) != 1 || doc.Version != "2.1.0" || data != export(t, p, "sarif") {
		t.Fatal("invalid or unstable portfolio SARIF", err)
	}
	run := doc.Runs[0]
	if len(run.Results) != p.Totals.Instances || run.Invocations[0].Success || len(run.Invocations[0].Notifications) != 1 || run.Properties["snapshotSha256"] != p.Digest {
		t.Fatal("lost incomplete coverage")
	}
	seen := map[string]bool{}
	for i, r := range run.Results {
		key := r.Fingerprints["krinoInstance/v1"]
		if len(key) != 64 || seen[key] || len(r.Suppressions) != 0 || r.RuleID != p.Findings[i].Advisory || r.Properties["instance"] == nil {
			t.Fatal("lost attribution or inferred suppression")
		}
		seen[key] = true
	}
	p.Findings[0].Decision = &Decision{Verdict: "false_positive", Reason: "verified exclusion"}
	p.Review = &Review{Reviewer: "lab"}
	if len(p.portfolioSARIF().Runs[0].Results[0].Suppressions) != 1 {
		t.Fatal("lost signed disposition")
	}
	p.Findings = nil
	p.Totals = Counts{}
	p.Authentication = &Authentication{Gaps: 1}
	if p.portfolioSARIF().Runs[0].Invocations[0].Success {
		t.Fatal("hidden policy gaps")
	}
	p.Authentication.Gaps = 0
	if !p.portfolioSARIF().Runs[0].Invocations[0].Success {
		t.Fatal("complete invocation")
	}
}
