package absorb

import (
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

var day0 = time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)

func f(rule string, action finding.Action) finding.Finding {
	return finding.Finding{
		RuleID: rule, Asset: "img",
		Package: &finding.PackageRef{PackageID: "p:" + rule, Name: "pkg"},
		Score:   &finding.Score{Action: action},
	}
}

func snap(at time.Time, fs ...finding.Finding) Snapshot {
	return Snapshot{At: at, Findings: fs}
}

func TestAbsorptionIsResolvedOverCreated(t *testing.T) {
	w := FromSnapshots([]Snapshot{
		snap(day0, f("CVE-1", finding.ActionSchedule), f("CVE-2", finding.ActionSchedule)),
		// CVE-1 fixed, CVE-3 and CVE-4 arrived.
		snap(day0.AddDate(0, 0, 30), f("CVE-2", finding.ActionSchedule), f("CVE-3", finding.ActionSchedule), f("CVE-4", finding.ActionSchedule)),
	})
	rate, ok := w.Absorption()
	if !ok {
		t.Fatal("no rate reported")
	}
	if rate != 0.5 {
		t.Fatalf("absorption = %.2f, want 0.50 (one resolved, two created)", rate)
	}
	if !w.Saturated() {
		t.Fatal("a programme resolving half of what arrives is not marked as falling behind")
	}
	if w.Backlog != 3 {
		t.Fatalf("backlog = %d, want 3", w.Backlog)
	}
}

func TestKeepingPaceIsReportedAsSuch(t *testing.T) {
	w := FromSnapshots([]Snapshot{
		snap(day0, f("CVE-1", finding.ActionSchedule), f("CVE-2", finding.ActionSchedule)),
		snap(day0.AddDate(0, 0, 30), f("CVE-3", finding.ActionSchedule)),
	})
	if w.Saturated() {
		t.Fatal("a programme clearing more than arrives was marked as falling behind")
	}
	if !strings.Contains(w.Summary(), "keeping pace") {
		t.Fatalf("summary = %q", w.Summary())
	}
}

func TestSilencingIsNotResolving(t *testing.T) {
	// A finding that leaves the active set because it was suppressed did not
	// get fixed, and counting it as resolved is the easiest way to make this
	// metric flatter than the truth.
	d := Compare(
		snap(day0, f("CVE-1", finding.ActionSuppress), f("CVE-2", finding.ActionSchedule)),
		snap(day0.AddDate(0, 0, 7), f("CVE-2", finding.ActionSchedule)),
	)
	if len(d.Resolved) != 0 {
		t.Fatalf("resolved = %v, want none: the finding was silenced, not fixed", d.Resolved)
	}
	if d.SuppressedNotResolved != 1 {
		t.Fatalf("suppressed count = %d, want 1", d.SuppressedNotResolved)
	}
}

func TestAChangedScoreDoesNotLookLikeANewFinding(t *testing.T) {
	before := f("CVE-1", finding.ActionSchedule)
	after := f("CVE-1", finding.ActionAct) // re-ranked after a KEV listing
	d := Compare(snap(day0, before), snap(day0.AddDate(0, 0, 1), after))
	if len(d.Created) != 0 || len(d.Resolved) != 0 {
		t.Fatalf("created=%v resolved=%v, want the finding carried", d.Created, d.Resolved)
	}
	if len(d.Carried) != 1 {
		t.Fatalf("carried = %v", d.Carried)
	}
}

func TestTheUrgentLaneIsTrackedSeparately(t *testing.T) {
	// Routine findings are being absorbed while the urgent lane falls behind —
	// exactly the case an aggregate ratio hides.
	w := FromSnapshots([]Snapshot{
		snap(day0,
			f("CVE-1", finding.ActionSchedule), f("CVE-2", finding.ActionSchedule),
			f("CVE-3", finding.ActionSchedule), f("KEV-1", finding.ActionAct)),
		snap(day0.AddDate(0, 0, 30),
			f("KEV-1", finding.ActionAct), f("KEV-2", finding.ActionAct), f("KEV-3", finding.ActionAct)),
	})
	overall, _ := w.Absorption()
	urgent, ok := w.AbsorptionActNow()
	if !ok {
		t.Fatal("no urgent-lane rate")
	}
	if urgent >= overall {
		t.Fatalf("urgent %.2f is not worse than overall %.2f, so the test does not cover the case", urgent, overall)
	}
	if !strings.Contains(w.Summary(), "act-now lane is worse") {
		t.Fatalf("summary = %q, want the urgent lane called out", w.Summary())
	}
}

func TestAQuietWindowHasNoRateRatherThanAnInfiniteOne(t *testing.T) {
	w := FromSnapshots([]Snapshot{
		snap(day0, f("CVE-1", finding.ActionSchedule)),
		snap(day0.AddDate(0, 0, 30)),
	})
	if _, ok := w.Absorption(); ok {
		t.Fatal("a rate was reported with nothing created; dividing by zero is how a metric stops being believed")
	}
	if !strings.Contains(w.Summary(), "no absorption rate to report") {
		t.Fatalf("summary = %q", w.Summary())
	}
}

func TestAGrowingBacklogIsExpressedAsADeadline(t *testing.T) {
	w := FromSnapshots([]Snapshot{
		snap(day0, f("CVE-1", finding.ActionSchedule)),
		snap(day0.AddDate(0, 0, 10),
			f("CVE-1", finding.ActionSchedule), f("CVE-2", finding.ActionSchedule),
			f("CVE-3", finding.ActionSchedule), f("CVE-4", finding.ActionSchedule),
			f("CVE-5", finding.ActionSchedule)),
	})
	if w.NetPerDay() <= 0 {
		t.Fatalf("net per day = %.2f, want positive with a growing backlog", w.NetPerDay())
	}
	days, ok := w.DaysToDouble()
	if !ok || days <= 0 {
		t.Fatalf("days to double = %.1f ok=%v", days, ok)
	}
	if !strings.Contains(w.Summary(), "doubles in") {
		t.Fatalf("summary = %q, want the projection stated", w.Summary())
	}
}

func TestPerTeamRatesShowWhoIsUnderwater(t *testing.T) {
	owner := func(f finding.Finding) string {
		if strings.HasPrefix(f.RuleID, "A-") {
			return "team-a"
		}
		return "team-b"
	}
	snaps := []Snapshot{
		snap(day0, f("A-1", finding.ActionSchedule), f("B-1", finding.ActionSchedule)),
		snap(day0.AddDate(0, 0, 30),
			f("A-1", finding.ActionSchedule), f("A-2", finding.ActionSchedule), f("A-3", finding.ActionSchedule)),
	}
	byTeam := ByOwner(snaps, owner)
	if _, ok := byTeam["team-a"].Absorption(); !ok {
		t.Fatal("no rate for team-a")
	}
	if !byTeam["team-a"].Saturated() {
		t.Fatal("team-a took on two new findings and cleared none, but is not marked as falling behind")
	}
	if byTeam["team-b"].Saturated() {
		t.Fatal("team-b cleared its only finding and is marked as falling behind")
	}
}

func TestMedianTimeToResolveUsesWhenTheFindingFirstAppeared(t *testing.T) {
	old := f("CVE-1", finding.ActionSchedule)
	old.FirstSeen = day0.AddDate(0, 0, -40)
	recent := f("CVE-2", finding.ActionSchedule)
	recent.FirstSeen = day0.AddDate(0, 0, -10)

	median, ok := TimeToResolve(snap(day0, old, recent), snap(day0.AddDate(0, 0, 1)))
	if !ok {
		t.Fatal("no median reported")
	}
	if median < 11*24*time.Hour {
		t.Fatalf("median = %s, want it measured from first sighting rather than from the scan", median)
	}
}
