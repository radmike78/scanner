package autofix

import (
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/verify"
)

var now = time.Date(2026, 9, 16, 9, 0, 0, 0, time.UTC)

func img(ref, digest string, pkgs ...asset.Package) *asset.Asset {
	return &asset.Asset{
		ID:       asset.NewID(asset.KindContainerImage, digest),
		Kind:     asset.KindContainerImage,
		Source:   asset.Source{Reference: ref, Digest: digest},
		Packages: pkgs,
		User:     "1001",
	}
}

func pkg(name, version string) asset.Package {
	return asset.Package{ID: "deb:" + name, Name: name, Version: version, Type: "deb"}
}

func f(rule, pkgName string, action finding.Action) finding.Finding {
	return finding.Finding{
		RuleID:  rule,
		Package: &finding.PackageRef{Name: pkgName, Version: "1.0"},
		Score:   &finding.Score{Action: action, Value: 50},
	}
}

const containerfile = "FROM registry.example.com/base:1.0\nCOPY ./bin /app\nUSER 1001\nENTRYPOINT [\"/app/server\"]\n"

func input(mod func(*Input)) Input {
	in := Input{
		Current:             img("app:1.4", "sha256:aaa", pkg("openssl", "3.0.11-1")),
		CurrentFindings:     []finding.Finding{f("CVE-1", "openssl", finding.ActionSchedule)},
		Candidate:           img("app:1.5", "sha256:bbb", pkg("openssl", "3.0.20-1")),
		CandidateFindings:   nil,
		SourceContainerfile: containerfile,
		ContainerfilePath:   "Containerfile",
		Verification: &verify.Result{
			Verdict:  verify.VerdictPass,
			Headline: "the candidate builds, carries the fixed version, starts cleanly and passed its smoke test",
			Steps:    []verify.StepResult{{Name: "Build the candidate", OK: true}},
			Baseline: verify.BaselineDiff{Comparable: true},
		},
	}
	if mod != nil {
		mod(&in)
	}
	return in
}

func TestAProvenImprovementBecomesAProposal(t *testing.T) {
	d := Evaluate(input(nil), DefaultGate())
	if !d.Proceed || d.Stage != StageProposed {
		t.Fatalf("decision = %+v", d)
	}
	p, err := Propose(input(nil), d, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Unproven {
		t.Fatal("a verified proposal was marked unproven")
	}
	if !strings.Contains(p.Title, "clears 1") {
		t.Fatalf("title = %q", p.Title)
	}
}

func TestTheNewBaseIsPinnedByDigest(t *testing.T) {
	// A tag that moves under a reviewed change turns it into an unreviewed one.
	p, err := Propose(input(nil), Evaluate(input(nil), DefaultGate()), now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Contents, "FROM app@sha256:bbb") {
		t.Fatalf("containerfile does not pin the digest:\n%s", p.Contents)
	}
	for _, keep := range []string{"COPY ./bin /app", "USER 1001", "ENTRYPOINT"} {
		if !strings.Contains(p.Contents, keep) {
			t.Fatalf("the application's own build steps were lost:\n%s", p.Contents)
		}
	}
}

func TestAnUnverifiedCandidateIsRefusedByDefault(t *testing.T) {
	in := input(func(i *Input) { i.Verification = nil })
	d := Evaluate(in, DefaultGate())
	if d.Proceed {
		t.Fatal("proposed a change that was never built or run")
	}
	if !strings.Contains(strings.Join(d.Blockers, " "), "nothing here is proven") {
		t.Fatalf("blockers = %v", d.Blockers)
	}
	if _, err := Propose(in, d, now); err == nil {
		t.Fatal("Propose built a proposal from a blocked decision")
	}
}

func TestSkippingProofIsDeliberateAndDeclaredInTheProposal(t *testing.T) {
	in := input(func(i *Input) { i.Verification = nil })
	gate := DefaultGate()
	gate.RequireProof = false

	d := Evaluate(in, gate)
	if !d.Proceed || !d.Unproven {
		t.Fatalf("decision = %+v, want it to proceed and be marked unproven", d)
	}
	p, err := Propose(in, d, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.Body, "> **This change was not built or run.**") {
		t.Fatalf("body does not lead with the warning:\n%s", p.Body[:200])
	}
	if !strings.Contains(p.CommitMessage, "Not verified") {
		t.Fatalf("commit message hides that nothing was proven:\n%s", p.CommitMessage)
	}
}

func TestAnUntestedCandidateIsNotTreatedAsABrokenOne(t *testing.T) {
	in := input(func(i *Input) {
		i.Verification = &verify.Result{
			Verdict:  verify.VerdictInconclusive,
			Headline: "podman is not available here, so the fix could not be tested",
		}
	})
	d := Evaluate(in, DefaultGate())
	if d.Proceed {
		t.Fatal("proposed on an inconclusive verification")
	}
	joined := strings.Join(d.Blockers, " ")
	if !strings.Contains(joined, "untested rather than broken") {
		t.Fatalf("blockers = %v, want the distinction preserved", d.Blockers)
	}
}

func TestAFailedVerificationBlocks(t *testing.T) {
	in := input(func(i *Input) {
		i.Verification = &verify.Result{Verdict: verify.VerdictIncompatible, Headline: "undefined symbol"}
	})
	if Evaluate(in, DefaultGate()).Proceed {
		t.Fatal("proposed a change that broke the application")
	}
}

func TestWarningsAreAcceptedOrRefusedByPolicy(t *testing.T) {
	in := input(func(i *Input) {
		i.Verification = &verify.Result{
			Verdict:  verify.VerdictPassWithWarnings,
			Headline: "no smoke test was given",
			Baseline: verify.BaselineDiff{Comparable: true},
		}
	})
	if !Evaluate(in, DefaultGate()).Proceed {
		t.Fatal("the default gate refused a pass-with-warnings result")
	}
	strict := DefaultGate()
	strict.AllowWarnings = false
	if Evaluate(in, strict).Proceed {
		t.Fatal("a strict gate accepted warnings")
	}
}

func TestARebuildThatMakesThingsWorseIsRefused(t *testing.T) {
	in := input(func(i *Input) {
		i.CandidateFindings = []finding.Finding{
			f("CVE-9", "newlib", finding.ActionAct),
			f("CVE-10", "newlib", finding.ActionSchedule),
		}
	})
	d := Evaluate(in, DefaultGate())
	if d.Proceed {
		t.Fatal("proposed a rebuild that introduces more than it clears")
	}
}

func TestAMissingBaselineCanBeMadeBlocking(t *testing.T) {
	in := input(func(i *Input) {
		i.Verification.Baseline = verify.BaselineDiff{Comparable: false}
	})
	if !Evaluate(in, DefaultGate()).Proceed {
		t.Fatal("the default gate blocked on a missing baseline")
	}
	strict := DefaultGate()
	strict.RequireBaseline = true
	d := Evaluate(in, strict)
	if d.Proceed {
		t.Fatal("a baseline-requiring gate proposed without one")
	}
	if !strings.Contains(strings.Join(d.Blockers, " "), "behavioural regression") {
		t.Fatalf("blockers = %v", d.Blockers)
	}
}

func TestWithoutAContainerfileThereIsNothingToPropose(t *testing.T) {
	in := input(func(i *Input) { i.SourceContainerfile = "" })
	d := Evaluate(in, DefaultGate())
	if d.Proceed {
		t.Fatal("proposed a change with no file to change")
	}
}

func TestTheBodyCarriesTheEvidenceAReviewerNeeds(t *testing.T) {
	in := input(func(i *Input) {
		i.CandidateFindings = []finding.Finding{f("CVE-NEW", "newlib", finding.ActionSchedule)}
		i.ScanSnapshot = "2026-09-16T09:00:00Z"
		i.FeedSnapshot = "Debian@2026-09-16T08:00:00Z"
	})
	d := Evaluate(in, DefaultGate())
	if !d.Proceed {
		t.Fatalf("blocked: %v", d.Blockers)
	}
	p, err := Propose(in, d, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"### Cleared", "CVE-1",
		"### Introduced by this change", "CVE-NEW",
		"### Evidence", "Verification: **pass**",
		"### Rollback", "sha256:aaa",
		"2026-09-16T09:00:00Z", "Debian@2026-09-16T08:00:00Z",
		"package(s) move",
	} {
		if !strings.Contains(p.Body, want) {
			t.Fatalf("body is missing %q:\n%s", want, p.Body)
		}
	}
}

func TestRollbackPinsTheExactArtifactThatWasRunning(t *testing.T) {
	p, err := Propose(input(nil), Evaluate(input(nil), DefaultGate()), now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Rollback.PreviousDigest != "sha256:aaa" {
		t.Fatalf("rollback = %+v", p.Rollback)
	}
	if !p.Rollback.Verified {
		t.Fatal("a verified change reported an unverified rollback path")
	}
	if !strings.Contains(p.Body, "a known artifact, not a rebuild") {
		t.Fatal("the body does not explain what rollback actually restores")
	}
}

func TestProposalsAreRateLimitedToWhatAReviewerWillRead(t *testing.T) {
	var proposals []*Proposal
	var decisions []Decision
	for i := 0; i < 10; i++ {
		proposals = append(proposals, &Proposal{Title: string(rune('a' + i))})
		d := Decision{}
		for j := 0; j < i; j++ {
			d.Impact.Clears = append(d.Impact.Clears, finding.Finding{})
		}
		decisions = append(decisions, d)
	}
	got := Limit(proposals, decisions, 3)
	if len(got) != 3 {
		t.Fatalf("limited to %d, want 3", len(got))
	}
	// The one clearing the most findings survives the cut.
	if got[0].Title != "j" {
		t.Fatalf("kept %q first, want the highest-impact proposal", got[0].Title)
	}
}
