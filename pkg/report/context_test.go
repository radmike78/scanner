package report

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

type placementCase struct {
	p                  *Portfolio
	d                  WorkloadReview
	b                  WorkloadBundle
	reviewer, producer signedFixture
	now                time.Time
}

func placement(t *testing.T) *placementCase {
	t.Helper()
	x := &placementCase{reviewer: newSignedFixture(t), producer: newSignedFixture(t)}
	x.now = x.producer.now
	manifest := "sha256:" + strings.Repeat("a", 64)
	policy := PodPolicy{Schema: "krino.pod-policy/v1", Cluster: "west", Namespace: "sales", UID: "scan", Generation: 2, App: "Billing", Producer: x.producer.policy.KeyDigest, From: x.now.Add(-time.Hour), Expires: x.now.Add(time.Hour), MaxAge: 3600}
	b := &x.b
	b.OperatorKey = x.producer.public
	b.Policy = fixtureBytes(t, policy)
	var err error
	b.Inventory, err = PodSnapshot(b.Policy, x.now, []PodRecord{{UID: "pod-1", Containers: 1, Images: []string{manifest[7:]}}})
	if err != nil {
		t.Fatal(err)
	}
	b.InventorySignature = ed25519.Sign(x.producer.private, b.Inventory)
	scope := ContextScope{Tenant: "blue", Link: "link", Registry: "registry", Authority: "registry.example", Repository: "api", Manifest: manifest, Platform: "linux/amd64", Snapshot: strings.Repeat("b", 64)}
	line := PackageScope{"deb", "debian-13", scope.Platform, "stable"}
	f := Instance{Package: &line, Identity: Identity{"untrusted label", manifest, "container", "CVE-2099-90001", "lib", "1.0"}, Proposal: "update lib", Overlap: Overlap{Expected: 1, Complete: 1}, Evidence: []Evidence{{Package: &line, Engine: "krino", Severity: "medium", Disposition: "affected", Context: &RiskContext{Advisory: &AdvisoryFacts{Reference: "doc", Observed: x.now, Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}}}}
	f.Risk = Rank(f)
	f.Intelligence = investigate(f)
	x.p = &Portfolio{Digest: scope.Snapshot, Captured: x.now, Totals: Counts{Assets: 1}, Coverage: []RunCoverage{{Asset: manifest}}, Findings: []Instance{f}}
	x.d = WorkloadReview{Schema: "krino.workload-review/v1", Scope: scope, Inventory: contextHash(b.Inventory), Policy: contextHash(b.Policy),
		Reviewer: "reviewer", Reference: "record", Observed: x.now, Expires: x.now.Add(time.Minute), Pod: "pod-1", Revision: "release-7", Container: "api",
		Service: "ledger", Business: "critical", Exposure: "internet", Account: "checkout", Permissions: []string{"read invoices"}, Data: "restricted", Dependents: []string{"orders"},
		Findings: []FindingReview{{Advisory: f.Advisory, Component: f.Component, Installed: f.Installed, Package: line, Reference: "security bulletin", Basis: "vendor_advisory", Status: "affected", Rationale: "Reviewed affected build", Function: "observed", Dependency: "transitive"}}}
	return x
}
func (x *placementCase) apply(t *testing.T, scope ContextScope, current string) error {
	t.Helper()
	x.b.Document = fixtureBytes(t, x.d)
	x.b.Signature = ed25519.Sign(x.reviewer.private, x.b.Document)
	return x.p.ApplyWorkload(scope, current, bytes.NewReader(fixtureBytes(t, x.b)), bytes.NewReader(x.reviewer.public), x.now)
}
func TestPlacementPriority(t *testing.T) {
	for _, public := range []bool{true, false} {
		x := placement(t)
		level := "Urgent"
		if !public {
			x.d.Exposure = "cluster"
			x.d.Business = "low"
			level = "High"
		}
		if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
			t.Fatal(err)
		}
		f := x.p.Findings[0]
		if f.Risk.Level != level || x.p.Campaigns[0].Security != level || x.p.Workload.Application != "Billing" || len(f.Evidence) != 1 || f.Evidence[0].Context.Exposure != "" || len(f.Response.Effects) < 5 || f.Decision != nil {
			t.Fatal(f)
		}
		if strings.Contains(strings.Join(f.Response.Defenses, " "), "NetworkPolicy") != public {
			t.Fatal(f.Response)
		}
		if public && f.Response.Direction != "Urgent remediation" {
			t.Fatal(f.Response)
		}
	}
}
func TestPlacementRejections(t *testing.T) {
	for name, change := range map[string]func(*placementCase){
		"tenant":               func(x *placementCase) { x.d.Scope.Tenant = "red" },
		"authority":            func(x *placementCase) { x.d.Scope.Authority = "other" },
		"link":                 func(x *placementCase) { x.d.Scope.Link = "other" },
		"wrong pod":            func(x *placementCase) { x.d.Pod = "pod-2" },
		"inventory tampering":  func(x *placementCase) { x.b.InventorySignature[0] ^= 1 },
		"self review":          func(x *placementCase) { x.reviewer = x.producer },
		"expired":              func(x *placementCase) { x.now = x.d.Expires },
		"future":               func(x *placementCase) { x.now = x.now.Add(-time.Second) },
		"policy":               func(x *placementCase) { x.b.Policy = append(x.b.Policy, ' ') },
		"conflicting review":   func(x *placementCase) { x.d.Findings = append(x.d.Findings, x.d.Findings[0]) },
		"wrong package":        func(x *placementCase) { x.d.Findings[0].Installed = "1.1" },
		"wrong distribution":   func(x *placementCase) { x.d.Findings[0].Package.Distribution = "debian-12" },
		"wrong platform":       func(x *placementCase) { x.d.Findings[0].Package.Platform = "linux/arm64" },
		"untested control":     func(x *placementCase) { x.d.Findings[0].Status = "mitigated" },
		"unjustified backport": func(x *placementCase) { x.d.Findings[0].Basis = "vendor_backport" },
		"missing VEX":          func(x *placementCase) { x.d.Findings[0].Basis = "openvex" },
	} {
		t.Run(name, func(t *testing.T) {
			x := placement(t)
			scope := x.d.Scope
			change(x)
			if x.apply(t, scope, x.d.Inventory) == nil || x.p.Workload != nil || x.p.Findings[0].Response != nil {
				t.Fatal("invalid claim took effect")
			}
		})
	}
	x := placement(t)
	if x.apply(t, x.d.Scope, strings.Repeat("f", 64)) == nil {
		t.Fatal("superseded inventory accepted")
	}
}
func TestReviewedApplicability(t *testing.T) {
	for _, status := range []string{"fixed", "not_affected", "mitigated", "unknown", "disputed"} {
		x := placement(t)
		r := &x.d.Findings[0]
		r.Status = status
		r.Function = ""
		switch status {
		case "fixed":
			r.Basis = "vendor_backport"
			r.Source = "source-lib"
			r.SourceVersion = "1.0-1"
		case "mitigated":
			r.Control = "ingress isolation"
			r.Test = "test-17"
		case "not_affected":
			r.Basis = "openvex"
			r.VEX = strings.Repeat("e", 64)
			x.p.Imports = []ImportedEvidence{{Manifest: x.d.Scope.Manifest, Sources: map[string]string{"openvex": r.VEX}, Statements: []VEXClaim{{Advisory: r.Advisory, Status: status, At: x.now, Author: "vendor"}}}}
			x.p.ExplainAt(x.now)
			if x.p.Findings[0].Response.Applicability != "reported affected" {
				t.Fatal("unsigned VEX changed applicability")
			}
			if x.apply(t, x.d.Scope, x.d.Inventory) != nil {
				t.Fatal("review failed")
			}
			if x.p.Findings[0].Response.Direction != "Independently reviewed non-applicability" {
				t.Fatal(x.p.Findings)
			}
			if x.p.acceptReview(x.p.Findings[0], r, x.now.Add(24*time.Hour)) {
				t.Fatal("stale VEX")
			}
			x.p.Imports[0].Manifest = "other"
			if x.p.acceptReview(x.p.Findings[0], r, x.now) {
				t.Fatal("wrong product")
			}
		default:
		}
		if x.p.Workload == nil && x.apply(t, x.d.Scope, x.d.Inventory) != nil {
			t.Fatal(status)
		}
		f := x.p.Findings[0]
		if f.Decision != nil || f.Response.Hold == "" || f.Proposal == "" || f.Response.Review.Status != status {
			t.Fatal(f)
		}
	}
}
func TestContextUncertainty(t *testing.T) {
	x := placement(t)
	f := &x.p.Findings[0]
	f.Evidence[0].Context.KEV = "listed"
	f.Proposal = ""
	f.Intelligence = investigate(*f)
	f.Risk = Rank(*f)
	x.p.ExplainAt(x.now.Add(24 * time.Hour))
	if f.Response.Direction != "Urgent investigation" || !strings.Contains(f.Response.Freshness, "Historical") || f.Response.Review != nil || x.p.Workload != nil || x.p.Campaigns[0].Security != "Urgent" {
		t.Fatal(f)
	}
	x = placement(t)
	x.p.Findings[0].Conflict = true
	if x.apply(t, x.d.Scope, x.d.Inventory) != nil || x.p.Findings[0].Response.Direction != "Urgent investigation" {
		t.Fatal("conflicting proposal allowed")
	}
}

func TestPlacementFastLaneAndControl(t *testing.T) {
	for _, threshold := range []float64{0.04, 0.05, 0.5, 0.51} {
		x := placement(t)
		x.d.Findings = nil
		x.d.FastEPSS = &threshold
		e := &x.p.Findings[0].Evidence[0]
		epss := 0.04
		e.EPSS = &epss
		e.Context.Advisory.CWE = "CWE-287"
		e.Context.Advisory.Control = "suggested only"
		err := x.apply(t, x.d.Scope, x.d.Inventory)
		if threshold > 0.5 {
			if err == nil {
				t.Fatal("weakened threshold accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		f := x.p.Findings[0]
		if (f.Risk.Level == "Urgent") != (threshold == epss) || f.Response.Review != nil ||
			!strings.Contains(strings.Join(f.Response.Effects, " "), "application role") {
			t.Fatal(f)
		}
	}
}

func TestReviewedSafeguards(t *testing.T) {
	x := placement(t)
	x.d.SecretMount = true
	x.d.Storage = "read-write"
	x.d.Seccomp = "unconfined"
	x.d.SELinux = "permissive"
	x.d.Ingress = "selected"
	x.d.Egress = "unselected"
	x.d.AddedCapabilities = []string{"NET_ADMIN"}
	if e := x.apply(t, x.d.Scope, x.d.Inventory); e != nil {
		t.Fatal(e)
	}
	if len(x.p.Workload.Safeguards) != 5 {
		t.Fatal(x.p.Workload.Safeguards)
	}
	for _, g := range x.p.Workload.Safeguards {
		if g.Observed == "" || g.Rollback == "" || g.Rule == "" || g.Action == "" || g.Risk == "" || g.Verify == "" || g.Impact == "" || g.Source.Revision == "" {
			t.Fatal(g)
		}
	}
	r := x.p.Findings[0].Response
	if !strings.Contains(r.Explanation.Application, "secret is mounted") || !strings.Contains(r.Explanation.Application, "saved data") || !strings.Contains(r.Explanation.ConditionsText, "network") || !strings.Contains(strings.Join(r.Defenses, " "), "outbound policy") || strings.Contains(strings.Join(r.Defenses, " "), "No inbound policy") {
		t.Fatal(r)
	}
	for _, edit := range []func(*WorkloadReview){
		func(d *WorkloadReview) { d.AddedCapabilities = []string{"UNTRUSTED<>"} },
		func(d *WorkloadReview) { d.AddedCapabilities = []string{"NET_ADMIN", "NET_ADMIN"} },
		func(d *WorkloadReview) { d.Storage = "write-all" },
		func(d *WorkloadReview) { d.Ingress = "safe" },
		func(d *WorkloadReview) { d.SELinux = "passed" },
		func(d *WorkloadReview) { d.Seccomp = "verified" },
	} {
		y := placement(t)
		edit(&y.d)
		if y.apply(t, y.d.Scope, y.d.Inventory) == nil {
			t.Fatal("invalid safeguard accepted")
		}
	}
}
