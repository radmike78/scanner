package vex

import (
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
)

var now = time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)

func opts() Options {
	return Options{Author: "Acme Ltd", ProductID: "pkg:oci/payments@sha256:9f2c", Now: now}
}

func f(rule string, r finding.Reachability) finding.Finding {
	return finding.Finding{
		RuleID: rule, Category: finding.CategoryVulnerability, Asset: "img",
		Reachability: r,
		Package:      &finding.PackageRef{Name: "libfoo", Version: "1.0", PURL: "pkg:rpm/libfoo@1.0"},
	}
}

func coverage(d time.Duration, mod func(*correlate.Coverage)) map[string]correlate.Coverage {
	c := correlate.Coverage{
		AssetID: "img", Observed: true,
		WindowStart: now.Add(-d), WindowEnd: now,
	}
	if mod != nil {
		mod(&c)
	}
	return map[string]correlate.Coverage{"img": c}
}

func find(doc *Document, rule string) (Statement, bool) {
	for _, s := range doc.Statements {
		if s.Vulnerability.Name == rule {
			return s, true
		}
	}
	return Statement{}, false
}

func TestAnAuthorIsRequired(t *testing.T) {
	if _, err := Emit(nil, nil, Options{ProductID: "p"}); err == nil {
		t.Fatal("emitted an unattributed VEX document: it asserts nothing and nobody can rely on it")
	}
}

func TestLongCleanObservationBecomesADefensibleNotAffected(t *testing.T) {
	doc, err := Emit([]finding.Finding{f("CVE-1", finding.ReachabilityInstalled)},
		coverage(45*24*time.Hour, nil), opts())
	if err != nil {
		t.Fatal(err)
	}
	s, _ := find(doc, "CVE-1")
	if s.Status != StatusNotAffected || s.Justification != JustNotInExecutePath {
		t.Fatalf("status=%q justification=%q, want a not-in-execute-path claim", s.Status, s.Justification)
	}
	if !strings.Contains(s.ImpactStatement, "45 days") {
		t.Fatalf("impact statement = %q, want the observation window stated so a reader can judge it", s.ImpactStatement)
	}
}

func TestNoNotAffectedClaimFromThinOrDirtyEvidence(t *testing.T) {
	cases := map[string]map[string]correlate.Coverage{
		"short window": coverage(3*24*time.Hour, nil),
		"lossy window": coverage(60*24*time.Hour, func(c *correlate.Coverage) { c.Lossy = true }),
		"learn mode":   coverage(60*24*time.Hour, func(c *correlate.Coverage) { c.LearnMode = true }),
		"no coverage":  nil,
	}
	for name, cov := range cases {
		doc, err := Emit([]finding.Finding{f("CVE-2", finding.ReachabilityInstalled)}, cov, opts())
		if err != nil {
			t.Fatal(err)
		}
		s, _ := find(doc, "CVE-2")
		if s.Status == StatusNotAffected {
			t.Fatalf("%s: published not_affected — this statement goes to other people's risk decisions", name)
		}
		if s.Status != StatusAffected {
			t.Fatalf("%s: status = %q, want affected", name, s.Status)
		}
	}
}

func TestUnobservedIsNeverPublishedAsNotAffected(t *testing.T) {
	doc, _ := Emit([]finding.Finding{f("CVE-3", finding.ReachabilityUnobserved)}, coverage(90*24*time.Hour, nil), opts())
	s, _ := find(doc, "CVE-3")
	if s.Status != StatusAffected {
		t.Fatalf("status = %q, want affected: nothing was observed about this component", s.Status)
	}
}

func TestVendorStatementsArePassedThroughNotReauthored(t *testing.T) {
	fi := f("CVE-4", finding.ReachabilityUnobserved)
	fi.VEX = &finding.VEX{
		Status:        finding.VEXNotAffected,
		Justification: "vulnerable_code_not_present",
		Source:        "https://access.redhat.com/csaf/cve-4.json",
	}
	doc, _ := Emit([]finding.Finding{fi}, nil, opts())
	s, _ := find(doc, "CVE-4")
	if s.Status != StatusNotAffected || s.Justification != JustVulnerableCodeNotPresent {
		t.Fatalf("status=%q justification=%q", s.Status, s.Justification)
	}
	if !strings.Contains(s.ImpactStatement, "relayed, not independently verified") {
		t.Fatalf("impact = %q, want the vendor's analysis attributed to the vendor", s.ImpactStatement)
	}
	if !strings.Contains(s.ImpactStatement, "access.redhat.com") {
		t.Fatalf("impact = %q, want the source document cited", s.ImpactStatement)
	}
}

func TestAffectedStatementsCarryAnAction(t *testing.T) {
	fi := f("CVE-5", finding.ReachabilityLoaded)
	fi.FixedVersion = "1.1"
	doc, _ := Emit([]finding.Finding{fi}, nil, opts())
	s, _ := find(doc, "CVE-5")
	if s.Status != StatusAffected {
		t.Fatalf("status = %q, want affected", s.Status)
	}
	if !strings.Contains(s.ActionStatement, "1.1") {
		t.Fatalf("action = %q, want the upgrade named: OpenVEX requires an action for affected", s.ActionStatement)
	}
}

func TestUnfixableFindingsSayThatPlainly(t *testing.T) {
	fi := f("CVE-6", finding.ReachabilityLoaded)
	fi.FixState = finding.FixStateWontFix
	doc, _ := Emit([]finding.Finding{fi}, nil, opts())
	s, _ := find(doc, "CVE-6")
	if !strings.Contains(s.ActionStatement, "No upstream fix") {
		t.Fatalf("action = %q, want it stated that no fix is coming", s.ActionStatement)
	}
}

func TestFindingsAreNeverSilentlyOmitted(t *testing.T) {
	in := []finding.Finding{
		f("CVE-7", finding.ReachabilityLoaded),
		f("CVE-8", finding.ReachabilityUnobserved),
		f("CVE-9", finding.ReachabilityInstalled),
	}
	doc, _ := Emit(in, nil, opts())
	if len(doc.Statements) != 3 {
		t.Fatalf("statements = %d, want 3: silence reads as an answer to whoever consumes this", len(doc.Statements))
	}
}

func TestNonVulnerabilityFindingsAreNotVEXStatements(t *testing.T) {
	fi := f("secret-aws-key", finding.ReachabilityLoaded)
	fi.Category = finding.CategorySecret
	doc, _ := Emit([]finding.Finding{fi}, nil, opts())
	if len(doc.Statements) != 0 {
		t.Fatalf("statements = %d, want 0: VEX speaks about vulnerabilities", len(doc.Statements))
	}
}

func TestDocumentIsValidOpenVEXShape(t *testing.T) {
	doc, _ := Emit([]finding.Finding{f("CVE-A", finding.ReachabilityLoaded)}, nil, opts())
	if doc.Context != Context || doc.Version != 1 || doc.ID == "" || doc.Author != "Acme Ltd" {
		t.Fatalf("document header = %+v", doc)
	}
	var sb strings.Builder
	if err := doc.Write(&sb); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"@context"`, `"@id"`, `"statements"`, `"vulnerability"`} {
		if !strings.Contains(sb.String(), want) {
			t.Fatalf("output missing %s:\n%s", want, sb.String())
		}
	}
}

func TestPublicationRequiresConsistentEvidence(t *testing.T) {
	fi := f("CVE-4", finding.ReachabilityInstalled)
	for _, v := range []*finding.VEX{{Status: finding.VEXAffected}, {Status: finding.VEXUnderInvestigation}, {Status: finding.VEXNotAffected, Source: "https://vendor.test"}, {Status: finding.VEXFixed}} {
		fi.VEX = v
		doc, err := Emit([]finding.Finding{fi}, coverage(DefaultMinObservation, nil), opts())
		if err != nil || doc.Statements[0].Status != StatusAffected {
			t.Fatal(v, err)
		}
	}
	fi.VEX = nil
	for _, mutate := range []func(*correlate.Coverage){func(c *correlate.Coverage) { c.AssetID = "other" }, func(c *correlate.Coverage) { c.WindowEnd = now.Add(time.Hour) }, func(c *correlate.Coverage) { c.WindowStart = time.Time{} }} {
		doc, err := Emit([]finding.Finding{fi}, coverage(DefaultMinObservation, mutate), opts())
		if err != nil || doc.Statements[0].Status != StatusAffected {
			t.Fatal("invalid coverage")
		}
	}
	o := opts()
	o.Inventory = &asset.Graph{Assets: []asset.Asset{{ID: "img", Kind: asset.KindContainerImage}}}
	fi.Package.Name = "linux-libc-dev"
	fi.VEX = brief.Build(fi, o.Inventory, brief.Options{}).NotAffected
	for _, kind := range []asset.Kind{asset.KindContainerImage, ""} {
		o.Inventory.Assets[0].Kind = kind
		doc, err := Emit([]finding.Finding{fi}, nil, o)
		if err != nil || (doc.Statements[0].Status == StatusNotAffected) != (kind != "") {
			t.Fatal(kind, err)
		}
	}
}
