package feed

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// State is the local copy's status for one source. It is persisted by the
// updater and travels with scan results, because a finding list is only
// meaningful alongside the data it was matched against.
type State struct {
	SourceID string `json:"source_id"`
	// Scope names the sub-feed within a source: one OSV ecosystem archive, one
	// distro's OVAL. A source is only as fresh as its least fresh scope, and
	// folding them into one state is how an Alpine sync failure hides behind a
	// healthy Debian one.
	Scope string `json:"scope,omitempty"`
	// Snapshot identifies the exact data used, so a scan can be reproduced and
	// so "why did this appear today" can be answered with a feed diff rather
	// than a shrug.
	//
	// It is a digest of the content, not a timestamp. Re-downloading an
	// unchanged archive must not look like the data moving, or every poll
	// triggers a re-evaluation and the whole point is lost.
	Snapshot    string    `json:"snapshot,omitempty"`
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	// LastChange is when the content last actually changed. A source that is
	// polled successfully but never changes is healthy; one that has not
	// changed in weeks when it usually changes hourly is a broken pipeline.
	LastChange time.Time `json:"last_change,omitempty"`
	Records    int       `json:"records,omitempty"`

	ConsecutiveFailures int    `json:"consecutive_failures,omitempty"`
	LastError           string `json:"last_error,omitempty"`
	// Saved is set when the data came from a copy kept on disk by an
	// earlier scan, because this one had no connection or the source did
	// not answer. LastSuccess then says how old that copy is.
	Saved bool `json:"saved_copy,omitempty"`
}

// Status is the freshness verdict for one source.
type Status string

const (
	// StatusFresh means the copy is within its staleness budget.
	StatusFresh Status = "fresh"
	// StatusAging means it is past due for a check but still trustworthy.
	StatusAging Status = "aging"
	// StatusStale means it is past its staleness budget: scans using it may be
	// missing advisories, and reports must say so.
	StatusStale Status = "stale"
	// StatusNever means this source has never synced successfully. Any
	// ecosystem it covers is effectively unscanned, which is far worse than a
	// stale copy and is never presented as a clean result.
	StatusNever Status = "never_synced"
)

// Assessment is one source's freshness verdict with the reasoning attached.
type Assessment struct {
	Source  Source        `json:"source"`
	State   State         `json:"state"`
	Status  Status        `json:"status"`
	Age     time.Duration `json:"age"`
	Message string        `json:"message"`
}

// Blocking reports whether this assessment should stop a scan being treated as
// authoritative.
func (a Assessment) Blocking() bool {
	return a.Status == StatusStale || a.Status == StatusNever
}

// Report is the freshness of the whole data set.
type Report struct {
	At          time.Time    `json:"at"`
	Assessments []Assessment `json:"assessments"`
}

// Assess evaluates every source against its own budget.
//
// Where a source reports several scopes, they are folded to the least healthy
// one: a source is exactly as current as its stalest part, and the alternative —
// taking whichever scope happened to be last in the slice — quietly reports a
// failed Alpine sync as fresh because Debian succeeded afterwards.
func Assess(sources []Source, states []State, now time.Time) Report {
	byID := fold(states)
	rep := Report{At: now}
	for _, src := range sources {
		st := byID[src.ID]
		rep.Assessments = append(rep.Assessments, assess(src, st, now))
	}
	sort.Slice(rep.Assessments, func(i, j int) bool {
		a, b := rep.Assessments[i], rep.Assessments[j]
		if rank(a.Status) != rank(b.Status) {
			return rank(a.Status) > rank(b.Status)
		}
		return a.Source.ID < b.Source.ID
	})
	return rep
}

// Recorded narrows a source list to the sources a set of states reports on.
//
// A scan bundle records the data that scan actually depended on, including a
// source it tried and failed to fetch. Judging freshness against every source
// Krino knows about instead would report each source this build does not use
// as "never synced", and a freshness gate built on that could never pass. A
// source that was deliberately skipped is not recorded and is not judged; one
// that failed is recorded with its error, and still blocks.
func Recorded(sources []Source, states []State) []Source {
	seen := make(map[string]bool, len(states))
	for _, s := range states {
		seen[s.SourceID] = true
	}
	var out []Source
	for _, src := range sources {
		if seen[src.ID] {
			out = append(out, src)
		}
	}
	return out
}

// fold reduces per-scope states to one per source, taking the least healthy.
func fold(states []State) map[string]State {
	byID := make(map[string]State, len(states))
	for _, s := range states {
		prev, ok := byID[s.SourceID]
		if !ok {
			byID[s.SourceID] = s
			continue
		}
		byID[s.SourceID] = worse(prev, s)
	}
	return byID
}

// worse picks the less healthy of two states for the same source. A scope that
// never synced beats a stale one, a stale one beats a fresh one, and failures
// are carried forward rather than averaged away.
func worse(a, b State) State {
	out := a
	switch {
	case a.LastSuccess.IsZero():
		out = a
	case b.LastSuccess.IsZero():
		out = b
	case b.LastSuccess.Before(a.LastSuccess):
		out = b
	}
	// The source is due as soon as any scope of it is, so the earliest attempt
	// — including a scope never attempted at all — decides.
	switch {
	case a.LastAttempt.IsZero() || b.LastAttempt.IsZero():
		out.LastAttempt = time.Time{}
	case b.LastAttempt.Before(out.LastAttempt):
		out.LastAttempt = b.LastAttempt
	case a.LastAttempt.Before(out.LastAttempt):
		out.LastAttempt = a.LastAttempt
	}
	// The failure count is the union of the problems, not the winner's own.
	if n := a.ConsecutiveFailures + b.ConsecutiveFailures; n > out.ConsecutiveFailures {
		out.ConsecutiveFailures = n
	}
	if out.LastError == "" {
		if a.LastError != "" {
			out.LastError = a.LastError
		} else {
			out.LastError = b.LastError
		}
	}
	// The scope is no longer a single one, so naming one of them would be a
	// lie. Assess reports on the source.
	out.Scope = ""
	return out
}

func assess(src Source, st State, now time.Time) Assessment {
	a := Assessment{Source: src, State: st}
	if st.LastSuccess.IsZero() {
		a.Status = StatusNever
		a.Message = fmt.Sprintf("%s has never synced: anything it covers is unscanned, not clean", src.Name)
		if st.LastError != "" {
			a.Message += " (last error: " + st.LastError + ")"
		}
		return a
	}
	a.Age = now.Sub(st.LastSuccess)
	switch {
	case a.Age < 0:
		a.Status = StatusStale
		a.Message = fmt.Sprintf("%s has a future timestamp, check the source and clock", src.Name)
	case a.Age > src.MaxStaleness:
		a.Status = StatusStale
		a.Message = fmt.Sprintf("%s is %s old, past its %s budget: findings from it may be missing",
			src.Name, short(a.Age), short(src.MaxStaleness))
	case a.Age > src.Cadence:
		a.Status = StatusAging
		a.Message = fmt.Sprintf("%s is %s old and due for a check", src.Name, short(a.Age))
	default:
		a.Status = StatusFresh
		a.Message = fmt.Sprintf("%s synced %s ago", src.Name, short(a.Age))
	}
	if st.ConsecutiveFailures > 0 {
		a.Message += fmt.Sprintf("; %d consecutive update failure(s)", st.ConsecutiveFailures)
	}
	return a
}

// Blocking returns the assessments that make a scan non-authoritative.
func (r Report) Blocking() []Assessment {
	var out []Assessment
	for _, a := range r.Assessments {
		if a.Blocking() {
			out = append(out, a)
		}
	}
	return out
}

// Worst is the least healthy status across all sources.
func (r Report) Worst() Status {
	worst := StatusFresh
	for _, a := range r.Assessments {
		if rank(a.Status) > rank(worst) {
			worst = a.Status
		}
	}
	return worst
}

// Summary is a single line for the top of a report.
func (r Report) Summary() string {
	counts := map[Status]int{}
	for _, a := range r.Assessments {
		counts[a.Status]++
	}
	if counts[StatusStale] == 0 && counts[StatusNever] == 0 {
		return fmt.Sprintf("vulnerability data current: %d of %d sources fresh",
			counts[StatusFresh], len(r.Assessments))
	}
	return fmt.Sprintf("vulnerability data incomplete: %d source(s) stale, %d never synced — findings may be missing",
		counts[StatusStale], counts[StatusNever])
}

func rank(s Status) int {
	switch s {
	case StatusNever:
		return 3
	case StatusStale:
		return 2
	case StatusAging:
		return 1
	}
	return 0
}

// Due returns the sources that should be checked now, most overdue first.
// Failed sources back off exponentially so that a source that is down does not
// become a tight retry loop against someone else's infrastructure.
func Due(sources []Source, states []State, now time.Time) []Source {
	byID := fold(states)
	type due struct {
		src     Source
		overdue time.Duration
	}
	var list []due
	for _, src := range sources {
		st := byID[src.ID]
		next := NextAttempt(src, st)
		if !next.After(now) {
			list = append(list, due{src, now.Sub(next)})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].overdue > list[j].overdue })
	out := make([]Source, 0, len(list))
	for _, d := range list {
		out = append(out, d.src)
	}
	return out
}

// MaxBackoff caps the retry interval for a failing source. Even a badly broken
// feed gets retried within this window, because the alternative is a source
// that silently stops updating forever after a bad week.
const MaxBackoff = 6 * time.Hour

// NextAttempt is when a source should next be checked.
func NextAttempt(src Source, st State) time.Time {
	if st.LastAttempt.IsZero() {
		// Never attempted: do it now.
		return time.Time{}
	}
	interval := src.Cadence
	if st.ConsecutiveFailures > 0 {
		backoff := time.Duration(math.Pow(2, math.Min(float64(st.ConsecutiveFailures), 10))) * time.Minute
		if backoff > MaxBackoff {
			backoff = MaxBackoff
		}
		if backoff > interval {
			interval = backoff
		}
	}
	return st.LastAttempt.Add(interval)
}

func short(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}
