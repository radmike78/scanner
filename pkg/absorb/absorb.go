// Package absorb measures whether a security programme is keeping pace.
//
// When discovery is cheap and effectively unbounded, the backlog is no longer a
// queue to work down — it is a level set by the difference between two rates.
// The number that matters is the absorption rate: findings resolved divided by
// findings created over a rolling window. Above 1.0 the programme is draining;
// below it, the programme is accumulating debt at a speed somebody else
// controls, and no amount of effort inside the queue changes that.
//
// This is deliberately a rate rather than a count. A team closing 200 findings
// a month looks productive on a dashboard and is still losing if 340 arrived.
// The only honest report is the ratio, and it belongs next to the finding
// counts rather than in an appendix.
package absorb

import (
	"fmt"
	"sort"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

// Snapshot is one scan's findings at a point in time.
type Snapshot struct {
	At       time.Time         `json:"at"`
	Findings []finding.Finding `json:"findings"`
}

// Delta is what changed between two consecutive snapshots.
type Delta struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`

	// Created are findings present in the later snapshot and not the earlier
	// one. Resolved are the reverse. Carried were present in both, which is the
	// number that quietly becomes the problem.
	Created  []string `json:"created"`
	Resolved []string `json:"resolved"`
	Carried  []string `json:"carried"`

	// CreatedActNow and ResolvedActNow track the urgent lane separately,
	// because a programme can be absorbing routine findings while falling
	// behind on the ones that matter — and the aggregate ratio hides it.
	CreatedActNow  int `json:"created_act_now"`
	ResolvedActNow int `json:"resolved_act_now"`

	// SuppressedNotResolved counts findings that left the active set because
	// they were silenced rather than fixed. Counting those as resolved is the
	// easiest way to make this metric lie, so they are separated.
	SuppressedNotResolved int `json:"suppressed_not_resolved"`
}

// Compare diffs two snapshots. Findings are identified by their stable key, so
// a finding that changes score between scans is carried, not re-created.
func Compare(prev, cur Snapshot) Delta {
	d := Delta{From: prev.At, To: cur.At}

	before := index(prev.Findings)
	after := index(cur.Findings)

	for key, f := range after {
		if _, existed := before[key]; existed {
			d.Carried = append(d.Carried, key)
			continue
		}
		d.Created = append(d.Created, key)
		if actNow(f) {
			d.CreatedActNow++
		}
	}
	for key, f := range before {
		if _, still := after[key]; still {
			continue
		}
		// A finding that disappeared because it was suppressed was not fixed.
		if suppressed(f) {
			d.SuppressedNotResolved++
			continue
		}
		d.Resolved = append(d.Resolved, key)
		if actNow(f) {
			d.ResolvedActNow++
		}
	}

	sort.Strings(d.Created)
	sort.Strings(d.Resolved)
	sort.Strings(d.Carried)
	return d
}

// Window is a series of deltas, which is what a rolling rate is computed over.
type Window struct {
	Deltas []Delta `json:"deltas"`
	// Backlog is the size of the active finding set at the end of the window.
	Backlog int `json:"backlog"`
}

// FromSnapshots builds a window from consecutive scans, oldest first.
func FromSnapshots(snaps []Snapshot) Window {
	sort.SliceStable(snaps, func(i, j int) bool { return snaps[i].At.Before(snaps[j].At) })
	var w Window
	for i := 1; i < len(snaps); i++ {
		w.Deltas = append(w.Deltas, Compare(snaps[i-1], snaps[i]))
	}
	if len(snaps) > 0 {
		w.Backlog = len(index(snaps[len(snaps)-1].Findings))
	}
	return w
}

// Created, Resolved and Carried total the window.
func (w Window) Created() int  { return sum(w.Deltas, func(d Delta) int { return len(d.Created) }) }
func (w Window) Resolved() int { return sum(w.Deltas, func(d Delta) int { return len(d.Resolved) }) }

// Absorption is resolved ÷ created. Above 1.0 the backlog is draining.
//
// With nothing created the ratio is undefined rather than infinite, and the
// second return value says so: reporting "∞" for a quiet month is how a metric
// stops being believed.
func (w Window) Absorption() (float64, bool) {
	created, resolved := w.Created(), w.Resolved()
	if created == 0 {
		return 0, false
	}
	return float64(resolved) / float64(created), true
}

// AbsorptionActNow is the same ratio for the urgent lane only.
func (w Window) AbsorptionActNow() (float64, bool) {
	created := sum(w.Deltas, func(d Delta) int { return d.CreatedActNow })
	resolved := sum(w.Deltas, func(d Delta) int { return d.ResolvedActNow })
	if created == 0 {
		return 0, false
	}
	return float64(resolved) / float64(created), true
}

// Saturated reports whether the programme is falling behind.
func (w Window) Saturated() bool {
	rate, ok := w.Absorption()
	return ok && rate < 1
}

// NetPerDay is how fast the backlog grows or shrinks, which is what turns a
// ratio into a date somebody can plan around.
func (w Window) NetPerDay() float64 {
	if len(w.Deltas) == 0 {
		return 0
	}
	span := w.Deltas[len(w.Deltas)-1].To.Sub(w.Deltas[0].From)
	if span <= 0 {
		return 0
	}
	net := float64(w.Created() - w.Resolved())
	return net / span.Hours() * 24
}

// DaysToDouble projects when the backlog will be twice its current size at the
// current net rate. It is a straight-line projection and says so: the point is
// to make an accumulating backlog legible as a deadline rather than a mood.
func (w Window) DaysToDouble() (float64, bool) {
	net := w.NetPerDay()
	if net <= 0 || w.Backlog == 0 {
		return 0, false
	}
	return float64(w.Backlog) / net, true
}

// Summary is the line that belongs at the top of an executive report.
func (w Window) Summary() string {
	rate, ok := w.Absorption()
	if !ok {
		return fmt.Sprintf("backlog %d; nothing new arrived in this window, so there is no absorption rate to report", w.Backlog)
	}
	verdict := "keeping pace"
	if rate < 1 {
		verdict = "falling behind"
	}
	line := fmt.Sprintf("absorption %.2f (%d resolved ÷ %d created) — %s; backlog %d",
		rate, w.Resolved(), w.Created(), verdict, w.Backlog)

	if urgent, ok := w.AbsorptionActNow(); ok && urgent < rate {
		line += fmt.Sprintf("; act-now lane is worse at %.2f", urgent)
	}
	if days, ok := w.DaysToDouble(); ok {
		line += fmt.Sprintf("; at this rate the backlog doubles in %.0f days", days)
	}
	if n := sum(w.Deltas, func(d Delta) int { return d.SuppressedNotResolved }); n > 0 {
		line += fmt.Sprintf("; %d finding(s) left the active set by being silenced rather than fixed, and are not counted as resolved", n)
	}
	return line
}

// ByOwner splits the window's rates per team, which is where the aggregate
// stops being actionable: one team underwater is invisible in a healthy total.
func ByOwner(snaps []Snapshot, ownerOf func(finding.Finding) string) map[string]Window {
	byOwner := map[string][]Snapshot{}
	for _, s := range snaps {
		grouped := map[string][]finding.Finding{}
		for _, f := range s.Findings {
			owner := ownerOf(f)
			if owner == "" {
				owner = "unassigned"
			}
			grouped[owner] = append(grouped[owner], f)
		}
		for owner, fs := range grouped {
			byOwner[owner] = append(byOwner[owner], Snapshot{At: s.At, Findings: fs})
		}
	}
	out := map[string]Window{}
	for owner, list := range byOwner {
		out[owner] = FromSnapshots(list)
	}
	return out
}

// TimeToResolve is the median age of the findings resolved in this window,
// measured from when each was first seen.
func TimeToResolve(prev, cur Snapshot) (time.Duration, bool) {
	before := index(prev.Findings)
	after := index(cur.Findings)

	var ages []time.Duration
	for key, f := range before {
		if _, still := after[key]; still || suppressed(f) {
			continue
		}
		first := f.FirstSeen
		if first.IsZero() {
			continue
		}
		ages = append(ages, cur.At.Sub(first))
	}
	if len(ages) == 0 {
		return 0, false
	}
	sort.Slice(ages, func(i, j int) bool { return ages[i] < ages[j] })
	return ages[len(ages)/2], true
}

func index(fs []finding.Finding) map[string]finding.Finding {
	out := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		out[f.Key()] = f
	}
	return out
}

func actNow(f finding.Finding) bool {
	return f.Score != nil && f.Score.Action == finding.ActionAct
}

func suppressed(f finding.Finding) bool {
	return f.Score != nil && f.Score.Action == finding.ActionSuppress
}

func sum(ds []Delta, get func(Delta) int) int {
	var total int
	for _, d := range ds {
		total += get(d)
	}
	return total
}
