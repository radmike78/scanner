package reeval

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

var now = time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)

func state(scope, snapshot string) feed.State {
	return feed.State{
		SourceID: "osv", Scope: scope, Snapshot: snapshot,
		LastSuccess: now, LastAttempt: now,
	}
}

func debianAsset(id string) asset.Asset {
	return asset.Asset{
		ID: id, Kind: asset.KindContainerImage,
		Platform:    asset.Platform{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages:    []asset.Package{{ID: id + "/openssl", Name: "openssl", Version: "3.0.11-1", Type: "deb"}},
		CollectedAt: now.Add(-48 * time.Hour),
	}
}

func alpineAsset(id string) asset.Asset {
	return asset.Asset{
		ID: id, Kind: asset.KindContainerImage,
		Platform:    asset.Platform{OS: "linux", Distro: "alpine", DistroVersion: "3.20"},
		Packages:    []asset.Package{{ID: id + "/busybox", Name: "busybox", Version: "1.36.1-r15", Type: "apk"}},
		CollectedAt: now.Add(-48 * time.Hour),
	}
}

func vuln(assetID, rule string, mod func(*finding.Finding)) finding.Finding {
	f := finding.Finding{
		Category: finding.CategoryVulnerability, RuleID: rule, Asset: assetID,
		Severity: finding.SeverityHigh,
		Package:  &finding.PackageRef{AssetID: assetID, PackageID: assetID + "/openssl", Name: "openssl", Version: "3.0.11-1", Type: "deb"},
	}
	if mod != nil {
		mod(&f)
	}
	return f
}

// The whole point: an identical archive is not a change. Trigger on the
// download and this is a scheduled rescan with extra steps.
func TestUnchangedContentIsNotAChange(t *testing.T) {
	before := []feed.State{state("Debian", "sha256:aa")}
	after := []feed.State{state("Debian", "sha256:aa")}

	moves := Moves(before, after)
	if len(moves) != 1 || moves[0].Kind != MoveUnchanged {
		t.Fatalf("moves = %+v, want one unchanged", moves)
	}
	if moves[0].Triggers() {
		t.Fatalf("identical content must not trigger a re-match")
	}
}

func TestDifferentContentIsAChange(t *testing.T) {
	moves := Moves([]feed.State{state("Debian", "sha256:aa")}, []feed.State{state("Debian", "sha256:bb")})
	if moves[0].Kind != MoveChanged || !moves[0].Triggers() {
		t.Fatalf("moves = %+v, want changed", moves)
	}
}

// A first sync is new to us, not new to the world. Reporting it as a wave of
// fresh advisories is how a tool loses trust on the day it is installed.
func TestFirstSyncIsLabelledSeparately(t *testing.T) {
	moves := Moves(nil, []feed.State{state("Debian", "sha256:aa")})
	if moves[0].Kind != MoveFirst {
		t.Fatalf("kind = %q, want first_sync", moves[0].Kind)
	}
	if !moves[0].Triggers() {
		t.Fatalf("a first sync still needs a match")
	}
	if !strings.Contains(moves[0].Why, "not necessarily new") {
		t.Fatalf("why = %q", moves[0].Why)
	}
}

func TestFailedRefreshIsReported(t *testing.T) {
	failed := feed.State{SourceID: "osv", Scope: "Alpine", Snapshot: "sha256:aa",
		ConsecutiveFailures: 2, LastError: "503 from the archive host"}
	moves := Moves([]feed.State{state("Alpine", "sha256:aa")}, []feed.State{failed})
	if moves[0].Kind != MoveFailed || !strings.Contains(moves[0].Why, "503") {
		t.Fatalf("moves = %+v, want a failure carrying the error", moves)
	}
	if moves[0].Triggers() {
		t.Fatalf("a failed refresh is not a change to act on")
	}
}

// "We stopped fetching it" and "it stopped mattering" look identical in the
// data, and only one of them is safe.
func TestAScopeThatVanishedIsAFailureNotASilence(t *testing.T) {
	moves := Moves([]feed.State{state("Debian", "sha256:aa")}, nil)
	if len(moves) != 1 || moves[0].Kind != MoveFailed {
		t.Fatalf("moves = %+v, want the dropped scope reported as failed", moves)
	}
	if !strings.Contains(moves[0].Why, "not checked this time") {
		t.Fatalf("why = %q", moves[0].Why)
	}
}

// The gating is what separates a re-evaluation from a rescan.
func TestOnlyInventoriesTheFeedSpeaksForAreReevaluated(t *testing.T) {
	deb := &Record{Asset: debianAsset("img-deb"), Feeds: []feed.State{state("Debian", "sha256:aa")}}
	alp := &Record{Asset: alpineAsset("img-alp"), Feeds: []feed.State{state("Alpine", "sha256:zz")}}

	moves := []Move{{SourceID: "osv", Scope: "Debian", Kind: MoveChanged}}
	affected, untouched := Affected([]*Record{deb, alp}, moves)
	if len(affected) != 1 || affected[0].Asset.ID != "img-deb" {
		t.Fatalf("affected = %+v, want only the Debian image", ids(affected))
	}
	if len(untouched) != 1 || untouched[0].Asset.ID != "img-alp" {
		t.Fatalf("untouched = %v, want the Alpine image left alone", ids(untouched))
	}
}

// KEV and EPSS speak about every finding, so they have no ecosystem to gate on.
func TestAScopelessMoveReachesEverything(t *testing.T) {
	deb := &Record{Asset: debianAsset("img-deb")}
	alp := &Record{Asset: alpineAsset("img-alp")}
	moves := []Move{{SourceID: "cisa-kev", Kind: MoveChanged}}
	affected, untouched := Affected([]*Record{deb, alp}, moves)
	if len(affected) != 2 || len(untouched) != 0 {
		t.Fatalf("affected = %v, untouched = %v", ids(affected), ids(untouched))
	}
}

func TestNothingMovedMeansNothingIsReevaluated(t *testing.T) {
	deb := &Record{Asset: debianAsset("img-deb")}
	moves := []Move{{SourceID: "osv", Scope: "Debian", Kind: MoveUnchanged}}
	affected, untouched := Affected([]*Record{deb}, moves)
	if len(affected) != 0 || len(untouched) != 1 {
		t.Fatalf("affected = %v, untouched = %v", ids(affected), ids(untouched))
	}
}

func ids(rs []*Record) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Asset.ID)
	}
	return out
}

// The case that matters most and that identity-only diffing misses entirely:
// the finding list is byte-identical and the world is not.
func TestKEVAdditionIsAChangeEvenWhenTheFindingIsIdentical(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-1", nil)}
	after := []finding.Finding{vuln("img", "CVE-2026-1", func(f *finding.Finding) { f.Threat.KEV = true })}

	changes := Diff(before, after)
	if len(changes) != 1 || changes[0].Kind != ChangeExploited {
		t.Fatalf("changes = %+v, want one now_exploited", changes)
	}
	if !changes[0].Urgent() {
		t.Fatalf("a KEV addition is not a digest item")
	}
}

func TestFixBecomingAvailableIsItsOwnChange(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-2", func(f *finding.Finding) { f.FixState = finding.FixStateNotFixed })}
	after := []finding.Finding{vuln("img", "CVE-2026-2", func(f *finding.Finding) {
		f.FixState = finding.FixStateFixed
		f.FixedVersion = "3.0.14-1"
	})}
	changes := Diff(before, after)
	if len(changes) != 1 || changes[0].Kind != ChangeFixAvailable {
		t.Fatalf("changes = %+v, want fix_available", changes)
	}
	if changes[0].After != "3.0.14-1" {
		t.Fatalf("after = %q", changes[0].After)
	}
}

// A moved target version invalidates a proposal somebody may already be
// reviewing, which is why it is not folded into "fix available".
func TestFixTargetMovingIsReported(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-3", func(f *finding.Finding) { f.FixedVersion = "3.0.13-1" })}
	after := []finding.Finding{vuln("img", "CVE-2026-3", func(f *finding.Finding) { f.FixedVersion = "3.0.14-1" })}
	changes := Diff(before, after)
	if len(changes) != 1 || changes[0].Kind != ChangeFixChanged {
		t.Fatalf("changes = %+v, want fix_changed", changes)
	}
}

func TestWithdrawnAdvisoryIsReportedNotDropped(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-4", nil)}
	changes := Diff(before, nil)
	if len(changes) != 1 || changes[0].Kind != ChangeResolved {
		t.Fatalf("changes = %+v, want resolved", changes)
	}
}

func TestNewFindingAppears(t *testing.T) {
	after := []finding.Finding{vuln("img", "CVE-2026-5", nil)}
	changes := Diff(nil, after)
	if len(changes) != 1 || changes[0].Kind != ChangeAppeared {
		t.Fatalf("changes = %+v, want appeared", changes)
	}
	if changes[0].Urgent() {
		t.Fatalf("an ordinary new finding is not a page")
	}
}

func TestANewKEVFindingIsUrgent(t *testing.T) {
	after := []finding.Finding{vuln("img", "CVE-2026-6", func(f *finding.Finding) { f.Threat.KEV = true })}
	changes := Diff(nil, after)
	if !changes[0].Urgent() {
		t.Fatalf("a new finding already in KEV is urgent")
	}
}

// EPSS is rescored daily. Forwarding every wobble is how a change feed gets
// filtered into a folder nobody opens.
func TestSmallEPSSMovesAreNotReported(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-7", func(f *finding.Finding) { f.Threat.EPSS = 0.30 })}
	after := []finding.Finding{vuln("img", "CVE-2026-7", func(f *finding.Finding) { f.Threat.EPSS = 0.38 })}
	if changes := Diff(before, after); len(changes) != 0 {
		t.Fatalf("changes = %+v, want nothing for an 0.08 move", changes)
	}

	after[0].Threat.EPSS = 0.72
	changes := Diff(before, after)
	if len(changes) != 1 || changes[0].Kind != ChangeEscalated {
		t.Fatalf("changes = %+v, want escalated for a 0.42 move", changes)
	}
}

func TestVendorStatementArrivingIsAChange(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-8", nil)}
	after := []finding.Finding{vuln("img", "CVE-2026-8", func(f *finding.Finding) {
		f.VEX = &finding.VEX{Status: finding.VEXNotAffected, Justification: "vulnerable_code_not_present", Source: "https://example.test/vex"}
	})}
	changes := Diff(before, after)
	if len(changes) != 1 || changes[0].Kind != ChangeVEX {
		t.Fatalf("changes = %+v, want vex_changed", changes)
	}
}

func TestOneFindingCanChangeInSeveralWaysAtOnce(t *testing.T) {
	before := []finding.Finding{vuln("img", "CVE-2026-9", nil)}
	after := []finding.Finding{vuln("img", "CVE-2026-9", func(f *finding.Finding) {
		f.Threat.KEV = true
		f.FixedVersion = "3.0.14-1"
		f.Severity = finding.SeverityCritical
	})}
	kinds := map[ChangeKind]bool{}
	for _, c := range Diff(before, after) {
		kinds[c.Kind] = true
	}
	for _, want := range []ChangeKind{ChangeExploited, ChangeFixAvailable, ChangeSeverity} {
		if !kinds[want] {
			t.Fatalf("missing %q; got %v", want, kinds)
		}
	}
}

// --- Run ---------------------------------------------------------------

func matcher(fs ...finding.Finding) Matcher {
	return func(a *asset.Asset) ([]finding.Finding, error) { return fs, nil }
}

func TestRunDoesNoWorkWhenNothingMoved(t *testing.T) {
	feeds := []feed.State{state("Debian", "sha256:aa")}
	rec := &Record{Asset: debianAsset("img"), Feeds: feeds, Findings: []finding.Finding{vuln("img", "CVE-2026-1", nil)}}

	called := 0
	res := Run([]*Record{rec}, feeds, func(a *asset.Asset) ([]finding.Finding, error) {
		called++
		return nil, nil
	}, now)

	if called != 0 {
		t.Fatalf("matcher called %d times; unchanged data must cost nothing", called)
	}
	if len(res.Untouched) != 1 {
		t.Fatalf("untouched = %v", res.Untouched)
	}
	if !strings.Contains(res.Summary(), "no advisory data changed") {
		t.Fatalf("summary = %q", res.Summary())
	}
}

func TestRunReevaluatesOnlyWhatTheChangeReaches(t *testing.T) {
	deb := &Record{Asset: debianAsset("img-deb"), Feeds: []feed.State{state("Debian", "sha256:aa"), state("Alpine", "sha256:zz")}}
	alp := &Record{Asset: alpineAsset("img-alp"), Feeds: []feed.State{state("Debian", "sha256:aa"), state("Alpine", "sha256:zz")}}

	after := []feed.State{state("Debian", "sha256:bb"), state("Alpine", "sha256:zz")}

	var seen []string
	res := Run([]*Record{deb, alp}, after, func(a *asset.Asset) ([]finding.Finding, error) {
		seen = append(seen, a.ID)
		return nil, nil
	}, now)

	if len(seen) != 1 || seen[0] != "img-deb" {
		t.Fatalf("re-matched %v, want only the Debian image", seen)
	}
	if len(res.Untouched) != 1 || res.Untouched[0] != "img-alp" {
		t.Fatalf("untouched = %v", res.Untouched)
	}
}

// A record scanned longer ago sits on an older snapshot, and is the one most
// likely to be wrong. An estate-wide "before" taken from the newest scan would
// leave exactly that record unevaluated.
func TestARecordOnAnOlderSnapshotIsStillReevaluated(t *testing.T) {
	stale := &Record{Asset: debianAsset("img-old"), Feeds: []feed.State{state("Debian", "sha256:aa")}}
	current := &Record{Asset: debianAsset("img-new"), Feeds: []feed.State{state("Debian", "sha256:bb")}}

	after := []feed.State{state("Debian", "sha256:bb")}

	var seen []string
	Run([]*Record{stale, current}, after, func(a *asset.Asset) ([]finding.Finding, error) {
		seen = append(seen, a.ID)
		return nil, nil
	}, now)

	if len(seen) != 1 || seen[0] != "img-old" {
		t.Fatalf("re-matched %v, want the record still on the old snapshot", seen)
	}
}

// A record that records no feed state was matched against we-do-not-know-what.
func TestARecordWithNoRecordedFeedsIsAlwaysReevaluated(t *testing.T) {
	rec := &Record{Asset: debianAsset("img")}
	seen := 0
	Run([]*Record{rec}, []feed.State{state("Debian", "sha256:aa")}, func(a *asset.Asset) ([]finding.Finding, error) {
		seen++
		return nil, nil
	}, now)
	if seen != 1 {
		t.Fatalf("matched %d times; an inventory with no recorded data source cannot be assumed current", seen)
	}
}

// A failed re-match must never overwrite a real answer with an empty one —
// that reads as "everything was fixed".
func TestAFailedRematchKeepsThePreviousAnswer(t *testing.T) {
	kept := []finding.Finding{vuln("img", "CVE-2026-1", nil)}
	rec := &Record{Asset: debianAsset("img"), Feeds: []feed.State{state("Debian", "sha256:aa")}, Findings: kept}

	res := Run([]*Record{rec}, []feed.State{state("Debian", "sha256:bb")},
		func(a *asset.Asset) ([]finding.Finding, error) {
			return nil, fmt.Errorf("advisory archive is corrupt")
		}, now)

	if len(rec.Findings) != 1 {
		t.Fatalf("stored findings = %d, want the previous answer kept", len(rec.Findings))
	}
	if res.Errors["img"] == "" {
		t.Fatalf("the failure must be reported, not swallowed: %+v", res)
	}
	if len(res.Changes) != 0 {
		t.Fatalf("a failed re-match produces no changes, got %+v", res.Changes)
	}
	if !strings.Contains(res.Summary(), "kept its previous results") {
		t.Fatalf("summary = %q", res.Summary())
	}
}

func TestOneFailedRecordDoesNotLoseTheOthers(t *testing.T) {
	bad := &Record{Asset: debianAsset("img-bad"), Feeds: []feed.State{state("Debian", "sha256:aa")}}
	good := &Record{Asset: debianAsset("img-good"), Feeds: []feed.State{state("Debian", "sha256:aa")}}

	res := Run([]*Record{bad, good}, []feed.State{state("Debian", "sha256:bb")},
		func(a *asset.Asset) ([]finding.Finding, error) {
			if a.ID == "img-bad" {
				return nil, fmt.Errorf("nope")
			}
			return []finding.Finding{vuln(a.ID, "CVE-2026-2", nil)}, nil
		}, now)

	if len(res.Reevaluated) != 1 || res.Reevaluated[0] != "img-good" {
		t.Fatalf("reevaluated = %v", res.Reevaluated)
	}
	if len(res.Changes) != 1 {
		t.Fatalf("changes = %+v", res.Changes)
	}
}

// While a feed could not be refreshed, "nothing new" is data we do not have,
// not data that says nothing.
func TestAPartialPassSaysSo(t *testing.T) {
	rec := &Record{Asset: debianAsset("img"), Feeds: []feed.State{state("Debian", "sha256:aa"), state("Alpine", "sha256:zz")}}
	after := []feed.State{
		state("Debian", "sha256:bb"),
		{SourceID: "osv", Scope: "Alpine", Snapshot: "sha256:zz", ConsecutiveFailures: 1, LastError: "timeout"},
	}
	res := Run([]*Record{rec}, after, matcher(), now)
	if len(res.Incomplete) != 1 {
		t.Fatalf("incomplete = %v, want the Alpine failure", res.Incomplete)
	}
	if !strings.Contains(res.Summary(), "partial") {
		t.Fatalf("summary = %q, want it to say the pass is partial", res.Summary())
	}
}

func TestSuccessfulRunUpdatesTheRecord(t *testing.T) {
	rec := &Record{Asset: debianAsset("img"), Feeds: []feed.State{state("Debian", "sha256:aa")}}
	after := []feed.State{state("Debian", "sha256:bb")}
	fresh := vuln("img", "CVE-2026-1", func(f *finding.Finding) { f.Threat.KEV = true })

	Run([]*Record{rec}, after, matcher(fresh), now)

	if len(rec.Findings) != 1 || rec.Findings[0].RuleID != "CVE-2026-1" {
		t.Fatalf("findings = %+v", rec.Findings)
	}
	if rec.Feeds[0].Snapshot != "sha256:bb" {
		t.Fatalf("the record must now point at the data it was matched against: %+v", rec.Feeds)
	}
	if !rec.MatchedAt.Equal(now) {
		t.Fatalf("matched_at = %s", rec.MatchedAt)
	}
	// The inventory is untouched: this stage never re-collects.
	if len(rec.Asset.Packages) != 1 || !rec.Asset.CollectedAt.Equal(now.Add(-48*time.Hour)) {
		t.Fatalf("the stored inventory must not change: %+v", rec.Asset)
	}
}

func TestUrgentChangesSortFirst(t *testing.T) {
	rec := &Record{Asset: debianAsset("img"), Feeds: []feed.State{state("Debian", "sha256:aa")},
		Findings: []finding.Finding{vuln("img", "CVE-2026-1", nil), vuln("img", "CVE-2026-2", nil)}}
	rec.Findings[1].Package.PackageID = "img/other"

	after := []feed.State{state("Debian", "sha256:bb")}
	updated := []finding.Finding{
		vuln("img", "CVE-2026-1", func(f *finding.Finding) { f.FixedVersion = "3.0.14-1" }),
		vuln("img", "CVE-2026-2", func(f *finding.Finding) { f.Threat.KEV = true }),
	}
	updated[1].Package.PackageID = "img/other"

	res := Run([]*Record{rec}, after, matcher(updated...), now)
	if len(res.Changes) != 2 {
		t.Fatalf("changes = %+v", res.Changes)
	}
	if res.Changes[0].Kind != ChangeExploited {
		t.Fatalf("first change = %q, want the exploited one to lead", res.Changes[0].Kind)
	}
	if len(res.Urgent()) != 1 {
		t.Fatalf("urgent = %+v", res.Urgent())
	}
}

func TestSummaryNamesWhatMoved(t *testing.T) {
	rec := &Record{Asset: debianAsset("img"), Feeds: []feed.State{state("Debian", "sha256:aa")}}
	res := Run([]*Record{rec}, []feed.State{state("Debian", "sha256:bb")},
		matcher(vuln("img", "CVE-2026-1", nil)), now)

	s := res.Summary()
	for _, want := range []string{"osv/Debian", "re-matched 1", "1 appeared"} {
		if !strings.Contains(s, want) {
			t.Fatalf("summary %q missing %q", s, want)
		}
	}
}
