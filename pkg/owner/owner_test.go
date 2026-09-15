package owner

import (
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

var now = time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)

func img(mod func(*asset.Asset)) *asset.Asset {
	a := &asset.Asset{ID: "img", Kind: asset.KindContainerImage,
		Workload: &asset.Workload{Namespace: "payments", ServiceAccount: "payments-sa"}}
	if mod != nil {
		mod(a)
	}
	return a
}

func fx(rule, pkg, fixed string, action finding.Action) finding.Finding {
	return finding.Finding{
		RuleID: rule, Asset: "img", FixedVersion: fixed,
		Package: &finding.PackageRef{Name: pkg, Version: "1.0"},
		Score:   &finding.Score{Action: action, Value: 80},
	}
}

func TestDeclaredOwnershipBeatsEveryHeuristic(t *testing.T) {
	a := img(func(a *asset.Asset) { a.Labels = map[string]string{OwnerAnnotation: "checkout-team"} })
	r := Resolver{NamespaceOwners: map[string]string{"payments": "payments-team"}, Default: "platform"}
	got := r.For(a)
	if got.Owner != "checkout-team" || !got.Confident {
		t.Fatalf("owner = %+v, want the declared annotation to win outright", got)
	}
}

func TestGuessedOwnersAreRoutedButMarkedUnconfident(t *testing.T) {
	got := Resolver{}.For(img(nil))
	if got.Owner != "payments-sa" {
		t.Fatalf("owner = %q, want the service account as a fallback", got.Owner)
	}
	if got.Confident {
		t.Fatal("a guessed owner was marked confident; the first reply should be able to be 'not ours'")
	}
}

func TestUnassignedIsVisibleRatherThanHidden(t *testing.T) {
	bare := &asset.Asset{ID: "img"}
	got := Resolver{}.For(bare)
	if got.Owner != "" || got.Source != SourceNone {
		t.Fatalf("assignment = %+v, want an explicit unassigned", got)
	}

	items := Route([]finding.Finding{fx("CVE-1", "libfoo", "1.1", finding.ActionAct)},
		map[string]*asset.Asset{"img": bare}, Resolver{}, DefaultSLA(), now)
	if len(Unassigned(items)) != 1 {
		t.Fatal("unowned work did not surface; an unowned queue is the failure mode, not an edge case")
	}
	if !strings.Contains(Summary(items, now), "no owner") {
		t.Fatalf("summary = %q, want unowned work called out first", Summary(items, now))
	}
}

func TestOneFixAcrossManyFindingsIsOneTicket(t *testing.T) {
	assets := map[string]*asset.Asset{"img": img(nil)}
	findings := []finding.Finding{
		fx("CVE-1", "openssl-libs", "3.0.7-19.el9", finding.ActionSchedule),
		fx("CVE-2", "openssl-libs", "3.0.7-19.el9", finding.ActionSchedule),
		fx("CVE-3", "openssl-libs", "3.0.7-19.el9", finding.ActionAct),
	}
	items := Route(findings, assets, Resolver{}, DefaultSLA(), now)
	if len(items) != 1 {
		t.Fatalf("items = %d, want 1: three findings, one upgrade, one ticket", len(items))
	}
	if items[0].Clears != 3 || len(items[0].Findings) != 3 {
		t.Fatalf("item = %+v, want all three findings attached", items[0])
	}
	if items[0].Action != string(finding.ActionAct) {
		t.Fatalf("action = %q, want the bundle to inherit its most urgent part", items[0].Action)
	}
}

func TestTicketKeysAreStableAcrossRescans(t *testing.T) {
	assets := map[string]*asset.Asset{"img": img(nil)}
	first := Route([]finding.Finding{fx("CVE-1", "libfoo", "1.1", finding.ActionAct)}, assets, Resolver{}, DefaultSLA(), now)
	// A later scan finds a second CVE fixed by the same upgrade, and scores
	// the first one differently. The ticket must not be duplicated.
	later := fx("CVE-1", "libfoo", "1.1", finding.ActionSchedule)
	second := Route([]finding.Finding{later, fx("CVE-2", "libfoo", "1.1", finding.ActionAct)},
		assets, Resolver{}, DefaultSLA(), now.Add(48*time.Hour))
	if first[0].Key != second[0].Key {
		t.Fatalf("key changed between scans: %q then %q", first[0].Key, second[0].Key)
	}
	if len(second) != 1 {
		t.Fatalf("items = %d, want the rescan to fold into the existing ticket", len(second))
	}
}

func TestTheSameFixOwnedByTwoTeamsStaysTwoTickets(t *testing.T) {
	assets := map[string]*asset.Asset{
		"a": {ID: "a", Labels: map[string]string{OwnerAnnotation: "team-one"}},
		"b": {ID: "b", Labels: map[string]string{OwnerAnnotation: "team-two"}},
	}
	f1 := fx("CVE-1", "libfoo", "1.1", finding.ActionAct)
	f2 := fx("CVE-1", "libfoo", "1.1", finding.ActionAct)
	f1.Asset, f2.Asset = "a", "b"
	if got := Route([]finding.Finding{f1, f2}, assets, Resolver{}, DefaultSLA(), now); len(got) != 2 {
		t.Fatalf("items = %d, want one per owning team", len(got))
	}
}

func TestDeadlinesComeFromActionNotSeverity(t *testing.T) {
	sla := DefaultSLA()
	a := img(nil)

	act := fx("CVE-1", "libfoo", "1.1", finding.ActionAct)
	due, ok := sla.Due(act, a, now)
	if !ok || due.Sub(now) != 7*24*time.Hour {
		t.Fatalf("act-now due in %s, want a week", due.Sub(now))
	}

	// A critical CVSS that the engine ranked as monitored gets no clock at all.
	monitored := fx("CVE-2", "libfoo", "", finding.ActionMonitor)
	monitored.Severity = finding.SeverityCritical
	if _, ok := sla.Due(monitored, a, now); ok {
		t.Fatal("a monitored finding was given a deadline; a due date nobody can action is a lie that expires")
	}
}

func TestInternetFacingWorkloadsGetHalfTheTime(t *testing.T) {
	sla := DefaultSLA()
	exposed := img(func(a *asset.Asset) { a.Workload.Exposure = asset.ExposureInternet })
	internal := img(func(a *asset.Asset) { a.Workload.Exposure = asset.ExposureCluster })

	f := fx("CVE-1", "libfoo", "1.1", finding.ActionAct)
	dueExposed, _ := sla.Due(f, exposed, now)
	dueInternal, _ := sla.Due(f, internal, now)
	if !dueExposed.Before(dueInternal) {
		t.Fatalf("exposed %s is not sooner than internal %s", dueExposed, dueInternal)
	}
}

func TestOverdueWorkIsCounted(t *testing.T) {
	assets := map[string]*asset.Asset{"img": img(nil)}
	old := fx("CVE-1", "libfoo", "1.1", finding.ActionAct)
	old.FirstSeen = now.Add(-30 * 24 * time.Hour)
	items := Route([]finding.Finding{old}, assets, Resolver{}, DefaultSLA(), now)
	if !items[0].Overdue(now) {
		t.Fatal("a month-old act-now item is not overdue")
	}
	if !strings.Contains(Summary(items, now), "past its deadline") {
		t.Fatalf("summary = %q, want overdue work named", Summary(items, now))
	}
}

func TestMonitoredAndSuppressedFindingsProduceNoWork(t *testing.T) {
	assets := map[string]*asset.Asset{"img": img(nil)}
	findings := []finding.Finding{
		fx("CVE-1", "libfoo", "", finding.ActionMonitor),
		fx("CVE-2", "libbar", "", finding.ActionSuppress),
	}
	if got := Route(findings, assets, Resolver{}, DefaultSLA(), now); len(got) != 0 {
		t.Fatalf("items = %d, want none: there is nothing for anyone to do", len(got))
	}
}

func TestDriftWorkSaysWhereToFixIt(t *testing.T) {
	assets := map[string]*asset.Asset{"img": img(nil)}
	f := fx("CVE-1", "requests", "2.20.0", finding.ActionSchedule)
	f.Drift = true
	items := Route([]finding.Finding{f}, assets, Resolver{}, DefaultSLA(), now)
	if !strings.Contains(items[0].Title, "installed at runtime") {
		t.Fatalf("title = %q, want it to say a rebuild will not do it", items[0].Title)
	}
}

func TestTeamLoadAnswersWhoHasWork(t *testing.T) {
	assets := map[string]*asset.Asset{
		"a": {ID: "a", Labels: map[string]string{OwnerAnnotation: "team-one"}},
		"b": {ID: "b", Labels: map[string]string{OwnerAnnotation: "team-one"}},
		"c": {ID: "c"},
	}
	var findings []finding.Finding
	for i, id := range []string{"a", "b", "c"} {
		f := fx("CVE-"+string(rune('1'+i)), "pkg"+id, "2.0", finding.ActionAct)
		f.Asset = id
		findings = append(findings, f)
	}
	load := TeamLoad(Route(findings, assets, Resolver{}, DefaultSLA(), now))
	if load["team-one"] != 2 || load["unassigned"] != 1 {
		t.Fatalf("load = %v, want two items for team-one and one unassigned", load)
	}
}
