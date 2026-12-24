// Package reeval re-matches stored inventories when the vulnerability data
// moves, instead of rescanning everything on a schedule.
//
// The scheduled rescan is a habit from a world where advisories arrived weekly.
// With a mean time-to-exploit around 20 hours, a nightly rescan is a 12-hour
// average delay you chose — and it spends that delay doing the expensive half
// of the work, pulling images that have not changed, to answer a question only
// the cheap half can answer. An image's package list does not change between
// pushes. The advisory data changes constantly. So the inventory is stored once
// and re-matched whenever the data underneath it moves.
//
// Two distinctions run through this package and are what make the output worth
// reading:
//
// Content, not clock. A feed is "changed" when its bytes differ, not when it
// was downloaded again. Trigger on the download and every poll is a change,
// which is the scheduled rescan wearing a new hat.
//
// The data moved, not the estate. A re-evaluation matches the same stored
// inventory, so any difference in the findings is attributable to the advisory
// data. A finding that appears because somebody pushed a new image is a
// different event with a different owner, and conflating them is how a change
// report becomes noise.
package reeval

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
)

// MoveKind is what happened to one feed scope between two runs.
type MoveKind string

const (
	// MoveChanged is the case this package exists for: the content differs.
	MoveChanged MoveKind = "changed"
	// MoveFirst is the first time we have seen this scope. Everything it says
	// is new to us, which is not the same as new to the world — reporting a
	// first sync as a wave of fresh advisories is how a tool loses trust on the
	// day it is installed.
	MoveFirst MoveKind = "first_sync"
	// MoveFailed means the scope could not be refreshed. Any conclusion drawn
	// without it is partial, and says so.
	MoveFailed MoveKind = "failed"
	// MoveUnchanged means the bytes are identical. No work follows.
	MoveUnchanged MoveKind = "unchanged"
)

// Move is one feed scope's transition.
type Move struct {
	SourceID string   `json:"source_id"`
	Scope    string   `json:"scope,omitempty"`
	Kind     MoveKind `json:"kind"`
	From     string   `json:"from,omitempty"`
	To       string   `json:"to,omitempty"`
	Why      string   `json:"why,omitempty"`
}

// Name is the scope's full identity, for messages.
func (m Move) Name() string {
	if m.Scope == "" {
		return m.SourceID
	}
	return m.SourceID + "/" + m.Scope
}

// Triggers reports whether this move means the stored answers might be wrong.
func (m Move) Triggers() bool { return m.Kind == MoveChanged || m.Kind == MoveFirst }

// Moves compares two sets of feed state and says what happened to each scope.
//
// A scope present before and missing now is not silently dropped: it is
// reported as failed, because "we stopped fetching it" and "it stopped
// mattering" look identical in the data and only one of them is safe.
func Moves(before, after []feed.State) []Move {
	was := index(before)
	var out []Move

	for _, s := range after {
		k := key(s)
		prev, seen := was[k]
		m := Move{SourceID: s.SourceID, Scope: s.Scope, From: prev.Snapshot, To: s.Snapshot}

		switch {
		case s.ConsecutiveFailures > 0 && s.LastError != "":
			m.Kind = MoveFailed
			m.Why = s.LastError
		case s.Snapshot == "":
			m.Kind = MoveFailed
			m.Why = "no snapshot recorded, so there is nothing to compare and nothing to trust"
		case !seen || prev.Snapshot == "":
			m.Kind = MoveFirst
			m.Why = "first copy of this data; its findings are new to us, not necessarily new"
		case prev.Snapshot == s.Snapshot:
			m.Kind = MoveUnchanged
		default:
			m.Kind = MoveChanged
			m.Why = "content differs from the copy the stored results were matched against"
		}
		out = append(out, m)
		delete(was, k)
	}

	// Whatever is left was there before and is not there now.
	for _, prev := range was {
		out = append(out, Move{
			SourceID: prev.SourceID, Scope: prev.Scope, From: prev.Snapshot,
			Kind: MoveFailed,
			Why:  "this source was used for the stored results but was not checked this time",
		})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

func index(states []feed.State) map[string]feed.State {
	idx := make(map[string]feed.State, len(states))
	for _, s := range states {
		idx[key(s)] = s
	}
	return idx
}

func key(s feed.State) string { return s.SourceID + "/" + s.Scope }

// Affected splits records into the ones a set of moves could change the answer
// for and the ones it cannot.
//
// The gating is the difference between a re-evaluation and a rescan. When a
// move names an ecosystem, only inventories containing that ecosystem are
// re-matched: a Debian archive moving cannot change the answer for an Alpine
// image, and re-matching it anyway costs real time on a large estate for a
// guaranteed-identical result. A move that names no scope — a KEV update, an
// EPSS rescore — touches everything, because those speak about every finding.
func Affected(records []*Record, moves []Move) (affected, untouched []*Record) {
	scopes := map[string]bool{}
	wide := false
	for _, m := range moves {
		if !m.Triggers() {
			continue
		}
		if m.Scope == "" {
			wide = true
			continue
		}
		scopes[m.Scope] = true
	}
	if !wide && len(scopes) == 0 {
		return nil, records
	}

	for _, r := range records {
		if wide || touches(r, scopes) {
			affected = append(affected, r)
			continue
		}
		untouched = append(untouched, r)
	}
	return affected, untouched
}

func touches(r *Record, scopes map[string]bool) bool {
	for _, eco := range match.EcosystemsFor(&r.Asset) {
		if scopes[string(eco)] {
			return true
		}
	}
	return false
}

// ChangeKind is what moved about one finding. The kinds are separate because
// they go to different people: a newly exploited vulnerability is a page, a
// newly available fix is a rebuild, and a withdrawn advisory is an apology.
type ChangeKind string

const (
	// ChangeAppeared is a finding the previous data did not report.
	ChangeAppeared ChangeKind = "appeared"
	// ChangeResolved is a finding the new data no longer reports — usually a
	// withdrawn or corrected advisory.
	ChangeResolved ChangeKind = "resolved"
	// ChangeFixAvailable is the one that unblocks work: the vulnerability was
	// already known and there was nothing to do about it, and now there is.
	ChangeFixAvailable ChangeKind = "fix_available"
	// ChangeFixChanged is a different fixed version than the one already
	// planned, which invalidates a proposal somebody may already be reviewing.
	ChangeFixChanged ChangeKind = "fix_changed"
	// ChangeExploited is a KEV addition. The finding is identical; the world is
	// not. Diffing on identity alone misses this entirely, which is why it has
	// its own kind.
	ChangeExploited ChangeKind = "now_exploited"
	// ChangeEscalated is a large jump in predicted exploitation probability.
	ChangeEscalated ChangeKind = "escalated"
	// ChangeSeverity is a re-rating.
	ChangeSeverity ChangeKind = "severity_changed"
	// ChangeVEX is a vendor statement arriving or changing, which is what turns
	// a finding into a suppression with a citation.
	ChangeVEX ChangeKind = "vex_changed"
)

// EscalationStep is how much EPSS must move to be worth reporting. Below this
// it is daily model noise, and forwarding noise is how a change feed gets
// filtered into a folder nobody opens.
const EscalationStep = 0.2

// Change is one difference attributable to the advisory data moving.
type Change struct {
	Kind    ChangeKind `json:"kind"`
	Asset   string     `json:"asset_id"`
	RuleID  string     `json:"rule_id"`
	Package string     `json:"package,omitempty"`
	Before  string     `json:"before,omitempty"`
	After   string     `json:"after,omitempty"`
	Why     string     `json:"why"`
	// Finding is the current state, so a caller can rank or route without
	// going back to the store.
	Finding finding.Finding `json:"finding"`
}

// Urgent reports whether this change is one somebody should hear about now
// rather than in a weekly digest.
func (c Change) Urgent() bool {
	switch c.Kind {
	case ChangeExploited, ChangeEscalated:
		return true
	case ChangeAppeared:
		return c.Finding.Threat.Exploited()
	}
	return false
}

// Diff compares two matches of the same inventory. Because the inventory is the
// same, every difference here is the data's doing.
func Diff(before, after []finding.Finding) []Change {
	was := byKey(before)
	now := byKey(after)
	var out []Change

	keys := make([]string, 0, len(now))
	for k := range now {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		f := now[k]
		prev, existed := was[k]
		if !existed {
			out = append(out, change(ChangeAppeared, f, "", "",
				"not reported by the previous advisory data"))
			continue
		}
		out = append(out, compare(prev, f)...)
	}

	gone := make([]string, 0)
	for k := range was {
		if _, still := now[k]; !still {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	for _, k := range gone {
		out = append(out, change(ChangeResolved, was[k], "", "",
			"no longer reported: the advisory was withdrawn, corrected, or narrowed"))
	}
	return out
}

// compare is the part that matters most. Two findings with the same key are
// "the same finding" for identity purposes and can still have become a
// completely different problem.
func compare(prev, f finding.Finding) []Change {
	var out []Change

	if !prev.Threat.Exploited() && f.Threat.Exploited() {
		out = append(out, change(ChangeExploited, f, "not listed", "listed in "+f.Threat.ExploitedBy(),
			"exploitation of this is now being reported rather than predicted"))
	}
	if d := f.Threat.EPSS - prev.Threat.EPSS; d >= EscalationStep {
		out = append(out, change(ChangeEscalated, f,
			fmt.Sprintf("EPSS %.2f", prev.Threat.EPSS), fmt.Sprintf("EPSS %.2f", f.Threat.EPSS),
			"predicted exploitation probability rose sharply"))
	}

	switch {
	case prev.FixedVersion == "" && f.FixedVersion != "":
		out = append(out, change(ChangeFixAvailable, f, "no fix", f.FixedVersion,
			"there was nothing to do about this before and now there is"))
	case prev.FixedVersion != "" && f.FixedVersion != "" && prev.FixedVersion != f.FixedVersion:
		out = append(out, change(ChangeFixChanged, f, prev.FixedVersion, f.FixedVersion,
			"the target version moved; any open proposal for this is now aiming at the wrong one"))
	}

	if prev.Severity != f.Severity && f.Severity != "" {
		out = append(out, change(ChangeSeverity, f, string(prev.Severity), string(f.Severity),
			"re-rated by the advisory source"))
	}

	if a, b := vexOf(prev), vexOf(f); a != b {
		out = append(out, change(ChangeVEX, f, a, b,
			"the vendor's statement about this product changed"))
	}
	return out
}

func vexOf(f finding.Finding) string {
	if f.VEX == nil {
		return ""
	}
	return string(f.VEX.Status)
}

func change(k ChangeKind, f finding.Finding, before, after, why string) Change {
	c := Change{Kind: k, Asset: f.Asset, RuleID: f.RuleID, Before: before, After: after, Why: why, Finding: f}
	if f.Package != nil {
		c.Package = f.Package.Name + " " + f.Package.Version
	}
	return c
}

func byKey(fs []finding.Finding) map[string]finding.Finding {
	idx := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		idx[f.Key()] = f
	}
	return idx
}

// Matcher re-runs the matching stage over a stored inventory. It never collects
// anything: the whole point is that the inventory is the constant.
type Matcher func(*asset.Asset) ([]finding.Finding, error)

// Result is one pass.
type Result struct {
	At    time.Time `json:"at"`
	Moves []Move    `json:"moves"`

	// Reevaluated and Untouched are the gating, made visible. An operator
	// should be able to see that a Debian archive moving did not cost them a
	// re-match of every Alpine image.
	Reevaluated []string `json:"reevaluated,omitempty"`
	Untouched   []string `json:"untouched,omitempty"`

	// Errors are assets whose re-match failed. Their stored results are left
	// exactly as they were: a failed re-match must never overwrite a real
	// answer with an empty one.
	Errors map[string]string `json:"errors,omitempty"`

	// Incomplete names the feed scopes that could not be refreshed. While this
	// is non-empty, "nothing new" is not a finding — it is the absence of one.
	Incomplete []string `json:"incomplete,omitempty"`

	Changes []Change `json:"changes,omitempty"`
}

// Run re-matches the records the data can reach and reports what it changed.
//
// The comparison is per record, against the snapshots that record was actually
// matched against. Records are scanned at different times and so sit on
// different copies of the data; a single estate-wide "before" would leave the
// ones scanned longest ago — the ones most likely to be wrong — unevaluated,
// because the estate-wide view says the feed has not moved since the most
// recent scan.
func Run(records []*Record, after []feed.State, m Matcher, now time.Time) Result {
	res := Result{At: now, Moves: Moves(Latest(records), after)}
	for _, mv := range res.Moves {
		if mv.Kind == MoveFailed {
			res.Incomplete = append(res.Incomplete, mv.Name()+": "+mv.Why)
		}
	}

	for _, r := range records {
		affected, _ := Affected([]*Record{r}, Moves(r.Feeds, after))
		if len(affected) == 0 {
			res.Untouched = append(res.Untouched, r.Asset.ID)
			continue
		}
		fresh, err := m(&r.Asset)
		if err != nil {
			if res.Errors == nil {
				res.Errors = map[string]string{}
			}
			res.Errors[r.Asset.ID] = err.Error()
			continue
		}
		res.Changes = append(res.Changes, Diff(r.Findings, fresh)...)
		res.Reevaluated = append(res.Reevaluated, r.Asset.ID)
		r.Findings = fresh
		r.Feeds = after
		r.MatchedAt = now
	}

	sort.SliceStable(res.Changes, func(i, j int) bool {
		a, b := res.Changes[i], res.Changes[j]
		if a.Urgent() != b.Urgent() {
			return a.Urgent()
		}
		if a.Asset != b.Asset {
			return a.Asset < b.Asset
		}
		return a.RuleID < b.RuleID
	})
	return res
}

// Urgent is the subset that should not wait for a digest.
func (r Result) Urgent() []Change {
	var out []Change
	for _, c := range r.Changes {
		if c.Urgent() {
			out = append(out, c)
		}
	}
	return out
}

// Triggered counts the scopes whose content actually moved.
func (r Result) Triggered() []Move {
	var out []Move
	for _, m := range r.Moves {
		if m.Triggers() {
			out = append(out, m)
		}
	}
	return out
}

// Summary is the line to log on every pass, including the quiet ones. A quiet
// pass is the expected outcome and should read like one.
func (r Result) Summary() string {
	moved := r.Triggered()
	if len(moved) == 0 && len(r.Reevaluated) == 0 && len(r.Incomplete) == 0 {
		return fmt.Sprintf("no advisory data changed: %d inventor%s left alone, nothing re-matched",
			len(r.Untouched), plural(len(r.Untouched)))
	}

	var names []string
	for _, m := range moved {
		names = append(names, m.Name())
	}
	line := fmt.Sprintf("%d feed scope(s) moved (%s): re-matched %d inventor%s, skipped %d the change cannot reach",
		len(moved), strings.Join(names, ", "), len(r.Reevaluated), plural(len(r.Reevaluated)), len(r.Untouched))

	counts := map[ChangeKind]int{}
	for _, c := range r.Changes {
		counts[c.Kind]++
	}
	if len(r.Changes) == 0 {
		line += "; no finding changed"
	} else {
		var parts []string
		for _, k := range []ChangeKind{ChangeExploited, ChangeEscalated, ChangeAppeared, ChangeFixAvailable, ChangeFixChanged, ChangeSeverity, ChangeVEX, ChangeResolved} {
			if counts[k] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
			}
		}
		line += "; " + strings.Join(parts, ", ")
	}

	if len(r.Errors) > 0 {
		line += fmt.Sprintf("; %d inventor%s could not be re-matched and kept its previous results",
			len(r.Errors), plural(len(r.Errors)))
	}
	if len(r.Incomplete) > 0 {
		line += fmt.Sprintf("; %d feed scope(s) could not be refreshed, so this pass is partial — "+
			"a quiet result here is data we do not have, not data that says nothing", len(r.Incomplete))
	}
	return line
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
