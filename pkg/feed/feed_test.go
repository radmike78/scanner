package feed

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)

func src(id string, cadence, maxStale time.Duration) Source {
	return Source{ID: id, Name: id, Kind: KindAdvisory, Cadence: cadence, MaxStaleness: maxStale}
}

func TestNeverSyncedIsNotCleanAndIsBlocking(t *testing.T) {
	rep := Assess([]Source{src("redhat-csaf", time.Hour, 48*time.Hour)}, nil, now)
	a := rep.Assessments[0]
	if a.Status != StatusNever || !a.Blocking() {
		t.Fatalf("status = %q blocking = %v, want a blocking never_synced", a.Status, a.Blocking())
	}
	if !strings.Contains(a.Message, "unscanned, not clean") {
		t.Fatalf("message = %q, want it to say the ecosystem is unscanned", a.Message)
	}
}

func TestStalenessIsJudgedPerSourceBudget(t *testing.T) {
	sources := []Source{
		src("ossf-malicious", 30*time.Minute, 12*time.Hour),
		src("eol", 24*time.Hour, 14*24*time.Hour),
	}
	// Both synced 24 hours ago: fatal for malicious-package data, fine for EOL.
	states := []State{
		{SourceID: "ossf-malicious", LastSuccess: now.Add(-24 * time.Hour), LastAttempt: now.Add(-24 * time.Hour)},
		{SourceID: "eol", LastSuccess: now.Add(-24 * time.Hour), LastAttempt: now.Add(-24 * time.Hour)},
	}
	got := map[string]Status{}
	for _, a := range Assess(sources, states, now).Assessments {
		got[a.Source.ID] = a.Status
	}
	if got["ossf-malicious"] != StatusStale {
		t.Fatalf("malicious-package feed = %q, want stale after 24h: the response window is hours", got["ossf-malicious"])
	}
	if got["eol"] != StatusFresh {
		t.Fatalf("EOL feed = %q, want fresh after 24h", got["eol"])
	}
}

func TestAgingIsVisibleButNotBlocking(t *testing.T) {
	s := src("osv", time.Hour, 24*time.Hour)
	states := []State{{SourceID: "osv", LastSuccess: now.Add(-3 * time.Hour), LastAttempt: now.Add(-3 * time.Hour)}}
	a := Assess([]Source{s}, states, now).Assessments[0]
	if a.Status != StatusAging {
		t.Fatalf("status = %q, want aging", a.Status)
	}
	if a.Blocking() {
		t.Fatal("aging should not block a scan; only stale and never-synced do")
	}
}

func TestSummarySaysWhenResultsMayBeIncomplete(t *testing.T) {
	sources := []Source{src("osv", time.Hour, 24*time.Hour), src("nvd", 2*time.Hour, 7*24*time.Hour)}
	fresh := []State{
		{SourceID: "osv", LastSuccess: now.Add(-10 * time.Minute)},
		{SourceID: "nvd", LastSuccess: now.Add(-10 * time.Minute)},
	}
	if got := Assess(sources, fresh, now).Summary(); !strings.Contains(got, "current") {
		t.Fatalf("summary = %q, want a clean statement", got)
	}
	stale := []State{
		{SourceID: "osv", LastSuccess: now.Add(-40 * 24 * time.Hour)},
		{SourceID: "nvd", LastSuccess: now.Add(-10 * time.Minute)},
	}
	got := Assess(sources, stale, now).Summary()
	if !strings.Contains(got, "may be missing") {
		t.Fatalf("summary = %q, want an explicit warning that findings may be missing", got)
	}
}

func TestFailingSourcesBackOffButAreRetriedWithinTheCap(t *testing.T) {
	s := src("nvd", 2*time.Hour, 7*24*time.Hour)
	st := State{SourceID: "nvd", LastAttempt: now, ConsecutiveFailures: 3, LastError: "429"}
	next := NextAttempt(s, st)
	if !next.After(now) {
		t.Fatal("a failing source should not be retried immediately")
	}
	hard := State{SourceID: "nvd", LastAttempt: now, ConsecutiveFailures: 50}
	if gap := NextAttempt(s, hard).Sub(now); gap > MaxBackoff {
		t.Fatalf("backoff = %s, want it capped at %s so a broken feed still recovers", gap, MaxBackoff)
	}
}

func TestDueOrdersTheMostOverdueFirstAndSkipsFreshSources(t *testing.T) {
	sources := []Source{
		src("osv", time.Hour, 24*time.Hour),
		src("kev", 2*time.Hour, 48*time.Hour),
		src("eol", 24*time.Hour, 14*24*time.Hour),
	}
	states := []State{
		{SourceID: "osv", LastAttempt: now.Add(-90 * time.Minute)},
		{SourceID: "kev", LastAttempt: now.Add(-10 * time.Hour)},
		{SourceID: "eol", LastAttempt: now.Add(-time.Minute)},
	}
	due := Due(sources, states, now)
	if len(due) != 2 {
		t.Fatalf("due = %d sources, want 2 (eol is not due yet)", len(due))
	}
	if due[0].ID != "kev" {
		t.Fatalf("first due = %q, want the most overdue source", due[0].ID)
	}
}

func TestNeverAttemptedSourcesAreDueImmediately(t *testing.T) {
	due := Due([]Source{src("redhat-csaf", time.Hour, 48*time.Hour)}, nil, now)
	if len(due) != 1 {
		t.Fatal("a source that has never been attempted should be due now")
	}
}

func TestDefaultSourcesCoverTheVendorsWeClaimToSupport(t *testing.T) {
	idx := SourceByID(DefaultSources())
	for _, id := range []string{"redhat-csaf", "msrc", "osv", "alpine-secdb", "debian-oval", "ubuntu-oval", "nvd", "epss", "cisa-kev", "ossf-malicious"} {
		if _, ok := idx[id]; !ok {
			t.Fatalf("default sources are missing %q", id)
		}
	}
	for _, s := range DefaultSources() {
		if s.Cadence <= 0 || s.MaxStaleness <= 0 {
			t.Fatalf("%s has no cadence or staleness budget", s.ID)
		}
		if s.MaxStaleness < s.Cadence {
			t.Fatalf("%s: staleness budget %s is shorter than its check interval %s", s.ID, s.MaxStaleness, s.Cadence)
		}
	}
}

func TestThreatFeedsAreNotAdvisoryFeeds(t *testing.T) {
	idx := SourceByID(DefaultSources())
	for _, id := range []string{"epss", "cisa-kev"} {
		if idx[id].Kind != KindThreat {
			t.Fatalf("%s is kind %q, want threat: ranking data must not be usable as a detection source", id, idx[id].Kind)
		}
	}
}

// A source with several scopes is exactly as current as its stalest one.
// Folding on "last state in the slice wins" is how a failed Alpine sync hides
// behind a Debian one that happened to be appended afterwards.
func TestOneFailingScopeIsNotHiddenByAHealthySibling(t *testing.T) {
	osv := Source{ID: "osv", Name: "OSV", Kind: KindAdvisory, Cadence: time.Hour, MaxStaleness: 24 * time.Hour}

	states := []State{
		{SourceID: "osv", Scope: "Alpine", LastAttempt: now, ConsecutiveFailures: 3, LastError: "503 from the archive host"},
		{SourceID: "osv", Scope: "Debian", Snapshot: "sha256:aa", LastSuccess: now, LastAttempt: now},
	}
	rep := Assess([]Source{osv}, states, now)
	got := rep.Assessments[0]
	if got.Status != StatusNever {
		t.Fatalf("status = %q, want never_synced — Alpine has no copy at all", got.Status)
	}
	if !strings.Contains(got.Message, "503") {
		t.Fatalf("message should carry the failure: %q", got.Message)
	}
}

func TestStalestScopeSetsTheAge(t *testing.T) {
	osv := Source{ID: "osv", Name: "OSV", Kind: KindAdvisory, Cadence: time.Hour, MaxStaleness: 24 * time.Hour}
	states := []State{
		{SourceID: "osv", Scope: "Debian", LastSuccess: now.Add(-40 * time.Hour), LastAttempt: now.Add(-40 * time.Hour)},
		{SourceID: "osv", Scope: "npm", LastSuccess: now, LastAttempt: now},
	}
	rep := Assess([]Source{osv}, states, now)
	if rep.Assessments[0].Status != StatusStale {
		t.Fatalf("status = %q, want stale — the Debian copy is 40h old", rep.Assessments[0].Status)
	}
}

// A source is due as soon as any of its scopes is.
func TestASourceIsDueWhenOneScopeIs(t *testing.T) {
	osv := Source{ID: "osv", Name: "OSV", Cadence: time.Hour}
	states := []State{
		{SourceID: "osv", Scope: "Debian", LastSuccess: now.Add(-3 * time.Hour), LastAttempt: now.Add(-3 * time.Hour)},
		{SourceID: "osv", Scope: "npm", LastSuccess: now, LastAttempt: now},
	}
	if due := Due([]Source{osv}, states, now); len(due) != 1 {
		t.Fatalf("Due() = %d sources, want the Debian scope to make osv due", len(due))
	}
}

// A source this build never uses is not "never synced": it is not part of the
// result at all, and judging it would make every freshness gate fail.
func TestOnlySourcesAScanRecordedAreJudged(t *testing.T) {
	got := Recorded(DefaultSources(), []State{{SourceID: "osv", Scope: "Debian"}, {SourceID: "cisa-kev"}})
	if len(got) != 2 || got[0].ID != "osv" && got[1].ID != "osv" {
		t.Fatalf("Recorded() = %+v, want osv and cisa-kev only", got)
	}
	if len(Recorded(DefaultSources(), nil)) != 0 {
		t.Fatalf("no recorded state means nothing to judge")
	}
}
