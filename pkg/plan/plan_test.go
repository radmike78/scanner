package plan

import (
	"bytes"
	"github.com/radmike78/scanner/pkg/urgent"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/owner"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/ssvc"
	"github.com/radmike78/scanner/pkg/verify"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func estate() *asset.Graph {
	img := asset.Asset{ID: "img", Kind: asset.KindContainerImage, Name: "registry/payments:1",
		Platform:    asset.Platform{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Labels:      map[string]string{"krino.dev/mission": "high", owner.OwnerAnnotation: "team-payments"},
		CollectedAt: now.Add(-2 * time.Hour),
		Packages: []asset.Package{
			{ID: "deb:libssl3", Name: "libssl3", Version: "3.0.11-1~deb12u2", Type: "deb", SourceName: "openssl"},
			{ID: "deb:openssl", Name: "openssl", Version: "3.0.11-1~deb12u2", Type: "deb", SourceName: "openssl"},
			{ID: "deb:libxml2", Name: "libxml2", Version: "2.9.14+dfsg-1.3", Type: "deb", SourceName: "libxml2"},
			{ID: "deb:linux-libc-dev", Name: "linux-libc-dev", Version: "6.1.55-1", Type: "deb", SourceName: "linux"},
			{ID: "deb:zlib1g", Name: "zlib1g", Version: "1:1.2.13", Type: "deb", SourceName: "zlib"},
			{ID: "npm:evil", Name: "evil", Version: "1.0.1", Type: "npm"},
			{ID: "golang:golang.org/x/net:0.20.0", Name: "golang.org/x/net", Version: "0.20.0", Type: "golang"},
		},
		Facts: &asset.Facts{Shells: []string{"/bin/sh"}},
	}
	pod := asset.Asset{ID: "pod", Kind: asset.KindRunningContainer, Name: "payments/api", Parents: []string{"img"},
		Workload: &asset.Workload{Namespace: "payments", Name: "api", Exposure: asset.ExposureInternet}}
	return &asset.Graph{Assets: []asset.Asset{img, pod}}
}

func f(rule, pkgID, name, typ, fixed, vector string) finding.Finding {
	return finding.Finding{RuleID: rule, Asset: "img", Category: finding.CategoryVulnerability,
		Package:      &finding.PackageRef{PackageID: pkgID, Name: name, Version: "x", Type: typ},
		FixedVersion: fixed, Threat: finding.Threat{CVSSVector: vector},
		Score: &finding.Score{Action: finding.ActionSchedule}}
}

const rce = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

func findings() []finding.Finding {
	ssl := f("CVE-2099-0001", "deb:libssl3", "libssl3", "deb", "3.0.15-1~deb12u1", rce)
	ssl.Threat.KEV = true
	ssl.Weaknesses = []string{"CWE-787"}
	ssl2 := f("CVE-2099-0002", "deb:openssl", "openssl", "deb", "3.0.13-1~deb12u1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N")
	xml := f("CVE-2099-0003", "deb:libxml2", "libxml2", "deb", "2.9.14+dfsg-1.3~deb12u1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
	kern := f("CVE-2099-0004", "deb:linux-libc-dev", "linux-libc-dev", "deb", "6.1.115-1", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
	zlib := f("CVE-2099-0005", "deb:zlib1g", "zlib1g", "deb", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
	mal := finding.Finding{RuleID: "MAL-2099-1", Asset: "img", Category: finding.CategorySupplyChain,
		Package: &finding.PackageRef{PackageID: "npm:evil", Name: "evil", Version: "1.0.1", Type: "npm"},
		Score:   &finding.Score{Action: finding.ActionAct}}
	gomod := f("CVE-2099-0006", "golang:golang.org/x/net:0.20.0", "golang.org/x/net", "golang", "0.23.0", rce)
	gomod.Code = &finding.CodePresence{Verdict: finding.CodeAbsent, Detail: "none of the vulnerable functions is in /app"}
	supp := f("CVE-2099-0007", "deb:libxml2", "libxml2", "deb", "", rce)
	supp.Score = &finding.Score{Action: finding.ActionSuppress, Reason: []string{"vendor says not affected"}, SuppressedBy: "vex"}
	return []finding.Finding{xml, zlib, ssl, ssl2, kern, mal, gomod, supp}
}

func TestThePlanIsActionsInTheRightOrder(t *testing.T) {
	p := Build(Input{Findings: findings(), Graph: estate(), Now: now, Policy: DefaultPolicy()})

	if p.Totals.Findings != 8 || p.Totals.NotAffected != 2 || p.Totals.Suppressed != 1 || p.Totals.InPlan != 5 {
		t.Fatalf("totals = %+v", p.Totals)
	}
	if len(p.Actions) != 3 {
		for _, a := range p.Actions {
			t.Logf("%d %s %s", a.Rank, a.Decision, a.Title)
		}
		t.Fatalf("actions = %d, want 3: one rebuild for the distro packages, remove the malicious package, contain zlib", len(p.Actions))
	}

	// Both Act; the rebuild carries a confirmed-exploitable KEV flaw, the
	// malicious package has no CVSS conditions to confirm, so the rebuild
	// leads on exploitability-here.
	first, second, third := p.Actions[0], p.Actions[1], p.Actions[2]
	if first.Kind != remediate.KindBaseImage || first.Decision != ssvc.Act {
		t.Errorf("first = %s %s %q", first.Kind, first.Decision, first.Title)
	}
	if first.Closes != 3 || len(first.Steps) != 2 {
		t.Errorf("rebuild closes %d with steps %v, want 3 findings across openssl and libxml2", first.Closes, first.Steps)
	}
	if !strings.Contains(strings.Join(first.Steps, ","), "openssl → 3.0.15-1~deb12u1") {
		t.Errorf("steps = %v: openssl must go to the higher of its two fixed versions", first.Steps)
	}
	if got := first.DueAt.Sub(now.Add(-2 * time.Hour)); got != 24*time.Hour {
		t.Errorf("due in %s after collection, want 24h for internet-facing Act", got)
	}
	if first.Owner.Owner != "team-payments" {
		t.Errorf("owner = %+v", first.Owner)
	}
	if second.Kind != remediate.KindRemovePackage || second.Decision != ssvc.Act {
		t.Errorf("second = %s %s %q", second.Kind, second.Decision, second.Title)
	}
	if third.Kind != remediate.KindMitigate || !strings.Contains(third.Title, "No fix yet for zlib ") {
		t.Errorf("third = %s %q", third.Kind, third.Title)
	}

	reasons := map[string]string{}
	for _, n := range p.NotAffected {
		reasons[n.RuleID] = n.Justification
	}
	if reasons["CVE-2099-0004"] != "vulnerable_code_not_in_execute_path" || reasons["CVE-2099-0006"] != "vulnerable_code_not_present" {
		t.Errorf("not affected = %+v", p.NotAffected)
	}
}

func TestATestedFixIsShownAndAFailureWins(t *testing.T) {
	fs := findings()
	verified := map[string]*verify.Result{}
	for _, f := range fs {
		key := EvidenceID(f, remediate.Candidate{})
		verified[key] = &verify.Result{EvidenceID: key, FindingID: f.RuleID, Verdict: verify.VerdictPass}
		if f.RuleID == "CVE-2099-0003" {
			verified[key].Verdict = verify.VerdictFailed
		}
	}
	p := Build(Input{Findings: fs, Graph: estate(), Now: now, Policy: DefaultPolicy(), Verified: verified})
	if p.Actions[0].Tested != string(verify.VerdictFailed) {
		t.Errorf("tested = %q: one failing test of a consolidated rebuild must show", p.Actions[0].Tested)
	}
}

func TestOverdueAndTheRendersSayWhatTheyShould(t *testing.T) {
	later := now.Add(48 * time.Hour)
	p := Build(Input{Findings: findings(), Graph: estate(), Now: later, Policy: DefaultPolicy()})
	if !p.Actions[0].Overdue || p.Totals.Overdue == 0 {
		t.Errorf("first action should be overdue 48h later: %+v", p.Actions[0])
	}
	var text, mdBuf bytes.Buffer
	if err := WriteText(&text, p, later, 3); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PLAN OF ATTACK", "OVERDUE", "Exploitable here?", "If exploited", "NOT EXPLOITABLE HERE (2)", "linux-libc-dev"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text missing %q:\n%s", want, text.String())
		}
	}
	if err := WriteMarkdown(&mdBuf, p, later); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mdBuf.String(), "| # | Decision |") || !strings.Contains(mdBuf.String(), "## Not exploitable here") {
		t.Errorf("markdown:\n%s", mdBuf.String())
	}
}

func TestAssumedMissionIsDeclared(t *testing.T) {
	g := estate()
	delete(g.Assets[0].Labels, "krino.dev/mission")
	p := Build(Input{Findings: findings(), Graph: g, Now: now, Policy: DefaultPolicy()})
	as := strings.Join(p.Assumptions(), "\n")
	if !strings.Contains(as, "mission and well-being impact was assumed medium") {
		t.Errorf("assumptions = %q", as)
	}
}

func TestUnfixedTrackFindingsBecomeOneWatchItem(t *testing.T) {
	g := estate()
	g.Assets[0].Labels["krino.dev/mission"] = "low"
	a := f("CVE-2099-0101", "deb:zlib1g", "zlib1g", "deb", "", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	b := f("CVE-2099-0102", "deb:libxml2", "libxml2", "deb", "", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	p := Build(Input{Findings: []finding.Finding{a, b}, Graph: g, Now: now, Policy: DefaultPolicy()})
	if len(p.Actions) != 1 || p.Actions[0].Kind != remediate.KindAccept || p.Actions[0].Closes != 2 {
		t.Fatalf("actions = %+v", p.Actions)
	}
	if !strings.Contains(p.Actions[0].Title, "Watch 2 unfixed package(s)") {
		t.Errorf("title = %q", p.Actions[0].Title)
	}
}

func TestSupplyChainIsStatedAndCounted(t *testing.T) {
	g := estate()
	g.Assets[0].Provenance = &asset.Provenance{Signatures: []string{"cosign signature tag"}, Verified: "not_verified", Detail: "no signer was named"}
	g.Assets[0].Lifecycle = []asset.Lifecycle{
		{Product: "debian", Cycle: "12", Supported: true, Latest: "12.15", Detail: "debian 12 is supported until 2028-06-30"},
		{Product: "go", Cycle: "1.20", Supported: false, Detail: "Go 1.20 stopped receiving security fixes on 2024-02-06"},
	}
	p := Build(Input{Findings: findings(), Graph: g, Now: now, Policy: DefaultPolicy()})
	sc := strings.Join(p.SupplyChain, "\n")
	for _, want := range []string{"1 malicious package(s)", "1 signature(s)", "UNSUPPORTED: Go 1.20", "krino provenance IMAGE"} {
		if !strings.Contains(sc, want) {
			t.Errorf("supply chain missing %q:\n%s", want, sc)
		}
	}
	if p.Totals.Unsupported != 1 || p.Totals.Unsigned != 1 || p.Totals.Malicious != 1 {
		t.Errorf("totals = %+v", p.Totals)
	}
	if !strings.Contains(p.Actions[0].Title, "current point release 12.15") {
		t.Errorf("title = %q", p.Actions[0].Title)
	}
}

// glibc ships as libc6 and libc-bin. With no fix yet, that is one action
// about glibc, and it must never say "remove it".
func TestUnfixedEssentialPackagesAreOneActionAndNeverRemoved(t *testing.T) {
	g := estate()
	g.Assets[0].Packages = append(g.Assets[0].Packages,
		asset.Package{ID: "deb:libc6", Name: "libc6", Version: "2.36-9", Type: "deb", SourceName: "glibc"},
		asset.Package{ID: "deb:libc-bin", Name: "libc-bin", Version: "2.36-9", Type: "deb", SourceName: "glibc", Essential: true})
	a := f("CVE-2099-0201", "deb:libc6", "libc6", "deb", "", rce)
	b := f("CVE-2099-0201", "deb:libc-bin", "libc-bin", "deb", "", rce)
	p := Build(Input{Findings: []finding.Finding{a, b}, Graph: g, Now: now, Policy: DefaultPolicy()})
	if len(p.Actions) != 1 || p.Actions[0].Closes != 2 {
		t.Fatalf("actions = %+v", p.Actions)
	}
	title := p.Actions[0].Title
	if !strings.Contains(title, "No fix yet for glibc") || strings.Contains(title, "remove it if") {
		t.Errorf("title = %q", title)
	}
}

func TestVerificationScopeAndPartialResults(t *testing.T) {
	fs := findings()[:2]
	results := map[string]*verify.Result{}
	for i, f := range fs {
		k := EvidenceID(f, remediate.Candidate{})
		results[k] = &verify.Result{EvidenceID: k, FindingID: f.RuleID, Verdict: verify.VerdictPass}
		if i == 0 {
			if v, _ := tested(fs, results, nil); v != "inconclusive" {
				t.Fatal("partial result", v)
			}
		}
	}
	if v, _ := tested(fs, results, nil); v != "pass" {
		t.Fatal(v)
	}
	if v, _ := tested(fs, results, map[string]remediate.Candidate{fs[0].Key(): {Version: "changed"}}); v != "inconclusive" {
		t.Fatal("different target accepted", v)
	}
	other := fs[0]
	other.Asset = "different-asset"
	if v, _ := tested([]finding.Finding{other}, results, nil); v != "" {
		t.Fatal("pass crossed asset boundaries", v)
	}
	for _, v := range []verify.Verdict{verify.VerdictInconclusive, "unknown", verify.VerdictPassWithWarnings} {
		results[EvidenceID(fs[1], remediate.Candidate{})].Verdict = v
		got, _ := tested(fs, results, nil)
		if got == "pass" || got == "" {
			t.Fatal("partial evidence hidden", v)
		}
	}
}

func TestUnfixedUrgencySurvivesWatchGrouping(t *testing.T) {
	for _, source := range []string{"score", "fast lane"} {
		t.Run(source, func(t *testing.T) {
			g := estate()
			g.Assets[0].Labels["krino.dev/mission"] = "low"
			a := f("CVE-2099-0101", "deb:zlib1g", "zlib1g", "deb", "", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
			b := a
			b.RuleID = "CVE-2099-0102"
			b.Score = &finding.Score{Action: finding.ActionAct}
			if source == "fast lane" {
				b.Score = nil
				b.Threat.EPSS = 0.8
			}
			p := Build(Input{Findings: []finding.Finding{a, b}, Graph: g, Now: now, Policy: DefaultPolicy()})
			if len(p.Actions) != 1 || p.Actions[0].Kind != remediate.KindMitigate || p.Actions[0].Decision != ssvc.Track || len(p.Actions[0].Findings) != 2 {
				t.Fatal("urgent group must remain a mitigation without rewriting SSVC")
			}
			if p.Actions[0].DueAt.After(now.Add(24 * time.Hour)) {
				t.Fatalf("urgent deadline lost: %v", p.Actions[0].DueAt)
			}
		})
	}
}

func TestLanePolicyAndMemberDeadlines(t *testing.T) {
	g := estate()
	g.Assets[0].Labels["krino.dev/mission"] = "low"
	g.Assets[1].CollectedAt = now.Add(-2 * time.Hour)
	a := f("CVE-2099-0101", "deb:zlib1g", "zlib1g", "deb", "", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	a.Threat.EPSS = .3
	b := a
	b.RuleID = "CVE-2099-0102"
	lane := urgent.DefaultPolicy()
	lane.EPSSThreshold = .3
	lane.InternetWindow = time.Hour
	in := Input{Graph: g, Policy: Policy{FastLane: &lane}, Now: now, Findings: []finding.Finding{a, b}, Ledger: urgent.Ledger{}}
	ack := urgent.Acknowledgement{Key: a.Key(), State: urgent.StateMitigated, By: "analyst"}
	in.Ledger[a.Key()] = ack
	for _, state := range []urgent.State{urgent.StateOpen, urgent.StateAcknowledged, urgent.StateAccepted, urgent.StateMitigated} {
		ack.Key = b.Key()
		ack.State = state
		ack.Until = now
		in.Ledger[b.Key()] = ack
		p := Build(in)
		if len(p.Actions) != 1 || !p.Actions[0].Urgent || p.Actions[0].Overdue != (state != urgent.StateMitigated) || p.Actions[0].Kind != remediate.KindMitigate {
			t.Fatalf("%s: %+v", state, p.Actions)
		}
	}
	lane.EPSSThreshold = 0
	if p := Build(in); p.Actions[0].Urgent || p.Actions[0].Kind != remediate.KindAccept {
		t.Fatal("disabled EPSS ignored")
	}
}

func TestGroupingTreatsAssetIDAsOpaque(t *testing.T) {
	a := findings()[5]
	a.Asset = "test|os|abc"
	a.Package = nil
	p := Build(Input{Findings: []finding.Finding{a}, Now: now})
	if len(p.Actions) != 1 || p.Actions[0].Kind != remediate.KindRemovePackage {
		t.Fatal(p.Actions)
	}
}
