package consensus

import (
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

var engines = []EngineProfile{
	{Name: "grype", ConsumesVendorVEX: false, Ecosystems: []string{"rpm", "deb", "apk", "python", "java"}},
	{Name: "trivy", ConsumesVendorVEX: true, Ecosystems: []string{"rpm", "deb", "apk", "python", "java", "golang"}},
	{Name: "govulncheck", ConsumesVendorVEX: false, Ecosystems: []string{"golang"}},
}

func f(rule, pkgType, feed string) finding.Finding {
	return finding.Finding{
		RuleID: rule, Asset: "container_image:sha256:abc", Severity: finding.SeverityHigh,
		Feed:    feed,
		Package: &finding.PackageRef{PackageID: "p1", Name: "libfoo", Version: "1.0", Type: pkgType},
	}
}

func TestAgreementAcrossEveryCoveringEngineIsConfirmed(t *testing.T) {
	out := Merge([]EngineFinding{
		{Engine: "grype", Finding: f("CVE-1", "rpm", "redhat-csaf")},
		{Engine: "trivy", Finding: f("CVE-1", "rpm", "redhat-csaf")},
	}, engines)
	if len(out) != 1 {
		t.Fatalf("merged into %d findings, want 1", len(out))
	}
	if out[0].Consensus.Tier != string(TierConfirmed) {
		t.Fatalf("tier = %q, want confirmed; govulncheck does not cover rpm so its silence is not dissent",
			out[0].Consensus.Tier)
	}
}

func TestNVDOnlyMatchMissedByAVEXAwareEngineIsResolvedAsBackport(t *testing.T) {
	out := Merge([]EngineFinding{
		{Engine: "grype", Finding: f("CVE-2", "rpm", "nvd"), FirstSeen: time.Now().Add(-90 * 24 * time.Hour)},
	}, engines)
	c := out[0].Consensus
	if c.Tier != string(TierResolved) {
		t.Fatalf("tier = %q, want resolved", c.Tier)
	}
	if !strings.Contains(strings.Join(c.Adjudication, " "), "without a version bump") {
		t.Fatalf("adjudication = %v, want the backport explanation", c.Adjudication)
	}
	if c.NeedsAdjudication() {
		t.Fatal("a resolved disagreement should not reach a human")
	}
}

func TestRecentAdvisoryIsTreatedAsFeedLagNotDisagreement(t *testing.T) {
	out := Merge([]EngineFinding{
		{Engine: "grype", Finding: f("CVE-3", "python", "osv"), FirstSeen: time.Now().Add(-24 * time.Hour)},
	}, engines)
	c := out[0].Consensus
	if !c.LagSuspected {
		t.Fatalf("adjudication = %v, want feed lag suspected for a one-day-old advisory", c.Adjudication)
	}
	if c.NeedsAdjudication() {
		t.Fatal("feed lag should not be presented to a human as scanner disagreement")
	}
}

func TestUnexplainedDisagreementIsContestedAndSaysSo(t *testing.T) {
	out := Merge([]EngineFinding{
		{Engine: "grype", Finding: f("CVE-4", "python", "osv"), FirstSeen: time.Now().Add(-120 * 24 * time.Hour)},
	}, engines)
	c := out[0].Consensus
	if c.Tier != string(TierContested) || !c.NeedsAdjudication() {
		t.Fatalf("tier = %q, want contested: this is the only class that needs a human", c.Tier)
	}
	if len(c.Missing) == 0 {
		t.Fatal("contested finding does not record which engine stayed silent")
	}
}

func TestMergeKeepsTheBestSourcedRecordWithoutLosingFixData(t *testing.T) {
	vendor := f("CVE-5", "rpm", "redhat-csaf")
	vendor.Severity = finding.SeverityMedium
	vendor.VEX = &finding.VEX{Status: finding.VEXAffected}

	cpe := f("CVE-5", "rpm", "nvd")
	cpe.Severity = finding.SeverityCritical
	cpe.FixedVersion = "1.1"
	cpe.FixState = finding.FixStateFixed
	cpe.Threat = finding.Threat{EPSS: 0.4, CVSSBase: 9.8, KEV: true}

	out := Merge([]EngineFinding{{Engine: "grype", Finding: cpe}, {Engine: "trivy", Finding: vendor}}, engines)
	got := out[0]
	if got.Feed != "redhat-csaf" {
		t.Fatalf("feed = %q, want the vendor record as the base", got.Feed)
	}
	if got.FixedVersion != "1.1" {
		t.Fatalf("fixed version = %q, want the fix data preserved from the other engine", got.FixedVersion)
	}
	if !got.Threat.KEV || got.Threat.EPSS != 0.4 {
		t.Fatalf("threat = %+v, want enrichment unioned across engines", got.Threat)
	}
	if got.Severity != finding.SeverityCritical {
		t.Fatalf("severity = %q, want the higher of the two", got.Severity)
	}
}

func TestPartialAgreementIsMajority(t *testing.T) {
	four := append(engines, EngineProfile{Name: "osv-scanner", Ecosystems: []string{"python", "java"}})
	out := Merge([]EngineFinding{
		{Engine: "grype", Finding: f("CVE-6", "python", "osv"), FirstSeen: time.Now().Add(-200 * 24 * time.Hour)},
		{Engine: "trivy", Finding: f("CVE-6", "python", "osv"), FirstSeen: time.Now().Add(-200 * 24 * time.Hour)},
	}, four)
	if out[0].Consensus.Tier != string(TierMajority) {
		t.Fatalf("tier = %q, want majority", out[0].Consensus.Tier)
	}
}

func TestConflictingVEXCannotSilenceEitherOrder(t *testing.T) {
	a := f("CVE-1", "rpm", "redhat-csaf")
	b := a
	a.VEX = &finding.VEX{Source: "https://vendor.test", Status: finding.VEXNotAffected, Justification: "vulnerable_code_not_present"}
	b.VEX = &finding.VEX{Status: finding.VEXAffected}
	for i := 0; i < 2; i++ {
		got := merge([]EngineFinding{{Finding: a}, {Finding: b}})
		if got.VEX.Status != finding.VEXUnderInvestigation || got.SupportsExclusion() {
			t.Fatal(got.VEX)
		}
		a, b = b, a
	}
}
