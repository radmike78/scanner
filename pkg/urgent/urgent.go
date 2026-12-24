// Package urgent is the fast lane: the small set of findings that cannot wait
// for the ordinary queue, each with its own clock.
//
// Mean time-to-exploit is now measured in hours rather than months, so a
// monthly patch window is a scheduling artifact from a world that no longer
// exists. But a fast lane only works if it is small. The moment everything is
// urgent, nothing is, and the lane becomes a second backlog with worse
// wording — so the entry criteria are narrow, the size is capped, and an
// oversubscribed lane is itself reported as a problem rather than quietly
// accepted.
//
// The clock ends in one of three states and never in silence: fixed,
// deliberately mitigated, or explicitly accepted by a named person. A deadline
// that simply passes is a breach, and a breach is reported with the name of
// whoever owned it.
package urgent

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// Trigger is why a finding entered the lane. They are recorded rather than
// collapsed into a severity, because "known exploited" and "high EPSS on an
// internet-facing service" call for different conversations.
type Trigger string

const (
	// TriggerKEV is presence in CISA's Known Exploited Vulnerabilities
	// catalogue: not a prediction, a report that it is happening.
	TriggerKEV Trigger = "known_exploited"
	// TriggerExploitedAndRunning is a KEV entry in code an agent watched load.
	TriggerExploitedAndRunning Trigger = "known_exploited_and_running"
	// TriggerHighEPSSExposed is a high predicted exploitation probability on
	// something reachable from outside.
	TriggerHighEPSSExposed Trigger = "likely_exploited_and_exposed"
)

// State is where an entry is in its clock.
type State string

const (
	// StateOpen is the default: the clock is running and nobody has said
	// anything.
	StateOpen State = "open"
	// StateAcknowledged means a named person has taken it, which stops it
	// being a surprise but does not stop the clock.
	StateAcknowledged State = "acknowledged"
	// StateMitigated means exposure was removed while the fix is prepared.
	// This is a legitimate way to finish inside the window.
	StateMitigated State = "mitigated"
	// StateAccepted means somebody with a name decided to carry the risk, with
	// a reason and an expiry.
	StateAccepted State = "accepted"
	// StateBreached means the window closed with none of the above.
	StateBreached State = "breached"
)

// Policy is the lane's entry criteria and clocks.
type Policy struct {
	// InternetWindow is how long an internet-facing entry has. The default is
	// 24 hours, which is the figure the guidance settled on and roughly the
	// current median time-to-exploit.
	InternetWindow time.Duration
	// InternalWindow is the same for everything else. Slower, because the
	// attacker needs a foothold first — but not a month.
	InternalWindow time.Duration
	// EPSSThreshold is the probability above which an internet-facing finding
	// joins the lane without being in KEV.
	EPSSThreshold float64
	// HonorKEVDueDate takes CISA's own deadline when it falls sooner than the
	// local window.
	HonorKEVDueDate bool
	// MaxLaneSize is the point at which the lane stops being credible. Beyond
	// it, nothing is dropped — the lane is flagged as oversubscribed, because
	// hiding the overflow is how a fast lane silently becomes a backlog.
	MaxLaneSize int
}

// DefaultPolicy is deliberately narrow.
func DefaultPolicy() Policy {
	return Policy{
		InternetWindow:  24 * time.Hour,
		InternalWindow:  72 * time.Hour,
		EPSSThreshold:   0.5,
		HonorKEVDueDate: true,
		MaxLaneSize:     10,
	}
}

// Effective preserves an explicitly disabled EPSS trigger.
func (p *Policy) Effective() Policy {
	if p == nil {
		return DefaultPolicy()
	}
	return *p
}

// Acknowledgement is a human's answer, recorded so the lane can tell the
// difference between handled and ignored.
type Acknowledgement struct {
	Key   string    `json:"key"`
	State State     `json:"state"`
	By    string    `json:"by"`
	At    time.Time `json:"at"`
	Note  string    `json:"note,omitempty"`
	// Until bounds an acceptance. An acceptance with no expiry is a silence
	// with paperwork, so one is required for StateAccepted.
	Until time.Time `json:"until,omitempty"`
}

// Ledger is the set of answers, keyed by finding.
type Ledger map[string]Acknowledgement

// LoadLedger reads the answers file. Both shapes are accepted — a JSON array of
// acknowledgements, which is what a human writes by hand, and an object keyed
// by finding key, which is what a UI writes back.
//
// Validation is deliberately strict on acceptance. An acceptance without a name
// is an anonymous decision nobody can be asked about later, and one without an
// expiry is a silence with paperwork attached; both are rejected here rather
// than discovered during an incident.
func LoadLedger(r io.Reader) (Ledger, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 {
		return Ledger{}, nil
	}

	ledger := Ledger{}
	if raw[0] == '[' {
		var list []Acknowledgement
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("decode ledger: %w", err)
		}
		for _, a := range list {
			if a.Key == "" {
				return nil, fmt.Errorf("ledger entry from %q has no key, so it cannot be matched to a finding", a.By)
			}
			ledger[a.Key] = a
		}
	} else {
		var byKey map[string]Acknowledgement
		if err := json.Unmarshal(raw, &byKey); err != nil {
			return nil, fmt.Errorf("decode ledger: %w", err)
		}
		for k, a := range byKey {
			a.Key = k
			ledger[k] = a
		}
	}

	for k, a := range ledger {
		switch a.State {
		case StateAcknowledged, StateMitigated, StateAccepted:
		default:
			return nil, fmt.Errorf("ledger entry %q has state %q; the fast lane only records acknowledged, mitigated or accepted", k, a.State)
		}
		if a.By == "" {
			return nil, fmt.Errorf("ledger entry %q has no owner; a decision nobody signed is not a decision", k)
		}
		if a.State == StateAccepted && a.Until.IsZero() {
			return nil, fmt.Errorf("ledger entry %q accepts the risk with no expiry; set \"until\" so the acceptance is revisited rather than forgotten", k)
		}
	}
	return ledger, nil
}

// Entry is one finding in the lane, with its clock.
type Entry struct {
	// Key is what a ledger entry names to answer this one: fixed, mitigated
	// or accepted. It is printed with every entry, because a decision that
	// needs its key reconstructed by hand is a decision nobody records.
	Key      string          `json:"key"`
	Finding  finding.Finding `json:"finding"`
	Owner    string          `json:"owner,omitempty"`
	Triggers []Trigger       `json:"triggers"`
	Reasons  []string        `json:"reasons"`

	OpenedAt time.Time `json:"opened_at"`
	DueAt    time.Time `json:"due_at"`
	// DueReason names which clock applied, so an argument about the deadline is
	// about policy rather than about arithmetic.
	DueReason string `json:"due_reason"`

	State State            `json:"state"`
	Ack   *Acknowledgement `json:"acknowledgement,omitempty"`

	// Interim is the containment available now, for the common case where the
	// fix cannot land inside the window.
	Interim string `json:"interim,omitempty"`
	// Fix is the version to move to, when one exists.
	Fix string `json:"fix,omitempty"`
}

// Remaining is time left on the clock; negative once breached.
func (e Entry) Remaining(now time.Time) time.Duration { return e.DueAt.Sub(now) }

// Overdue reports whether the window closed without a resolution.
func (e Entry) Overdue(now time.Time) bool {
	switch e.State {
	case StateMitigated, StateAccepted:
		return false
	}
	return now.After(e.DueAt)
}

// Lane is the selected set.
type Lane struct {
	Entries []Entry   `json:"entries"`
	At      time.Time `json:"at"`
	Policy  Policy    `json:"policy"`
	// Oversubscribed means the lane is too big to be a fast lane.
	Oversubscribed bool `json:"oversubscribed"`
}

// Select builds the lane. Nothing is dropped: a lane too large to be credible
// is reported as such, because the alternative is a fast lane that quietly
// becomes the backlog it was meant to bypass.
func Select(findings []finding.Finding, g *asset.Graph, ledger Ledger, p Policy, now time.Time) Lane {
	lane := Lane{At: now, Policy: p}

	for _, f := range findings {
		if f.Suppressed() {
			continue // a vendor said it does not apply; the lane is not the place to relitigate that
		}
		a := placement(g, f.Asset)
		triggers, reasons := classify(f, a, p)
		if len(triggers) == 0 {
			continue
		}

		e := Entry{
			Key:      f.Key(),
			Finding:  f,
			Triggers: triggers,
			Reasons:  reasons,
			OpenedAt: openedAt(f, a, now),
			Fix:      f.FixedVersion,
			Interim:  interim(a),
		}
		if a != nil && a.Workload != nil {
			e.Owner = a.Workload.ServiceAccount
			if ns := a.Workload.Namespace; e.Owner == "" || e.Owner == "default" {
				e.Owner = ns
			}
		}
		e.DueAt, e.DueReason = deadline(f, a, e.OpenedAt, p)
		e.State, e.Ack = state(f, ledger, now, e.DueAt)
		lane.Entries = append(lane.Entries, e)
	}

	// Soonest deadline first: the lane is a work order, not a report.
	sort.SliceStable(lane.Entries, func(i, j int) bool {
		if lane.Entries[i].DueAt.Equal(lane.Entries[j].DueAt) {
			return lane.Entries[i].Finding.RuleID < lane.Entries[j].Finding.RuleID
		}
		return lane.Entries[i].DueAt.Before(lane.Entries[j].DueAt)
	})
	lane.Oversubscribed = p.MaxLaneSize > 0 && len(lane.Entries) > p.MaxLaneSize
	return lane
}

// HighEPSSExposed reports whether the prediction and exposure meet the
// fast-lane threshold. KEV entries have their own trigger.
func (p Policy) HighEPSSExposed(f finding.Finding, e asset.Exposure) bool {
	return !f.Threat.Exploited() && e == asset.ExposureInternet && p.EPSSThreshold > 0 && f.Threat.EPSS >= p.EPSSThreshold
}

// classify decides whether a finding belongs in the lane, and why.
func classify(f finding.Finding, a *asset.Asset, p Policy) ([]Trigger, []string) {
	var triggers []Trigger
	var reasons []string

	exposed := exposure(a) == asset.ExposureInternet
	running := f.Reachability == finding.ReachabilityExecuted ||
		f.Reachability == finding.ReachabilityLoaded ||
		f.Reachability == finding.ReachabilityExposed

	if f.Threat.Exploited() {
		// Proven-unused code is the one exemption, and it requires positive
		// evidence: an unobserved asset does not qualify, because nobody looked.
		if f.Reachability == finding.ReachabilityInstalled {
			return nil, nil
		}
		if running {
			triggers = append(triggers, TriggerExploitedAndRunning)
			reasons = append(reasons, "listed in "+f.Threat.ExploitedBy()+", and an agent saw this code running")
		} else {
			triggers = append(triggers, TriggerKEV)
			reasons = append(reasons, "listed in "+f.Threat.ExploitedBy()+": exploitation is being reported, not predicted")
		}
	}

	if p.HighEPSSExposed(f, exposure(a)) {
		triggers = append(triggers, TriggerHighEPSSExposed)
		reasons = append(reasons, fmt.Sprintf("EPSS %.2f on a workload reachable from outside the cluster", f.Threat.EPSS))
	}

	if len(triggers) > 0 && exposed {
		reasons = append(reasons, "internet-facing, so the window is the short one")
	}
	return triggers, reasons
}

// deadline picks the clock and names it.
func deadline(f finding.Finding, a *asset.Asset, from time.Time, p Policy) (time.Time, string) {
	window, why := p.InternalWindow, "internal exposure"
	if exposure(a) == asset.ExposureInternet {
		window, why = p.InternetWindow, "internet-facing"
	}
	due := from.Add(window)
	reason := fmt.Sprintf("%s: %s from first sighting", why, window)

	// CISA publishes its own due date. Where it is sooner, it wins — an
	// external obligation is not something local policy gets to relax.
	if p.HonorKEVDueDate && !f.Threat.KEVDueAt.IsZero() && f.Threat.KEVDueAt.Before(due) {
		return f.Threat.KEVDueAt, "CISA KEV remediation due date"
	}
	return due, reason
}

func state(f finding.Finding, ledger Ledger, now, due time.Time) (State, *Acknowledgement) {
	if ack, ok := ledger[f.Key()]; ok {
		switch ack.State {
		case StateAccepted:
			// An acceptance that has run out stops protecting anything.
			if !now.Before(ack.Until) {
				a := ack
				return StateBreached, &a
			}
			a := ack
			return StateAccepted, &a
		case StateMitigated, StateAcknowledged:
			a := ack
			if ack.State == StateAcknowledged && now.After(due) {
				return StateBreached, &a
			}
			return ack.State, &a
		}
	}
	if now.After(due) {
		return StateBreached, nil
	}
	return StateOpen, nil
}

// placement finds the asset whose workload decides the clock. A finding on an
// image is answered by the containers running it: an image sitting in a
// registry is exposed exactly as much as the most exposed thing deployed from
// it, and the containment advice belongs to that workload, not the image.
func placement(g *asset.Graph, id string) *asset.Asset {
	if g == nil {
		return nil
	}
	best, ok := g.ByID()[id]
	if !ok {
		best = nil
	}
	for _, d := range g.Descendants(id) {
		if d.Workload == nil {
			continue
		}
		if best == nil || best.Workload == nil || rank(d.Workload.Exposure) > rank(best.Workload.Exposure) {
			best = d
		}
	}
	return best
}

// rank orders exposure from least to most reachable. It mirrors the asset
// package's own ordering; it is repeated rather than exported because the
// ordering is a judgement about reachability, not a property of the type.
func rank(e asset.Exposure) int {
	switch e {
	case asset.ExposureInternet:
		return 4
	case asset.ExposureCluster:
		return 3
	case asset.ExposureLocal:
		return 2
	case asset.ExposureNone:
		return 1
	}
	return 0
}

// interim is the containment available immediately, which matters because the
// honest answer inside 24 hours is often "we cannot ship the fix, but we can
// remove the reachable path".
func interim(a *asset.Asset) string {
	if a == nil || a.Workload == nil {
		return ""
	}
	switch {
	case a.Workload.Exposure == asset.ExposureInternet:
		return "narrow the ingress or network policy so the workload is not reachable from outside while the fix is prepared"
	case a.Workload.Privileged || a.Workload.HostPID || a.Workload.HostNetwork:
		return "drop the host privilege this workload holds, which removes the part that makes exploitation reach the node"
	}
	return ""
}

func exposure(a *asset.Asset) asset.Exposure {
	if a == nil || a.Workload == nil {
		return asset.ExposureUnknown
	}
	return a.Workload.Exposure
}

// openedAt is when the clock started. It is first sighting where we recorded
// one, then the scan that produced the finding — falling through to evaluation
// time only when neither is known.
//
// The order matters more than it looks. If the clock started at evaluation
// time, re-running the command would reset every deadline, and a lane whose
// deadlines move when you look at them cannot be breached — which is the same
// as having no deadlines at all.
func openedAt(f finding.Finding, a *asset.Asset, now time.Time) time.Time {
	switch {
	case !f.FirstSeen.IsZero():
		return f.FirstSeen
	case !f.LastSeen.IsZero():
		return f.LastSeen
	case a != nil && !a.CollectedAt.IsZero():
		return a.CollectedAt
	}
	return now
}

// Breached returns the entries whose window closed with nothing said.
func (l Lane) Breached() []Entry {
	var out []Entry
	for _, e := range l.Entries {
		if e.Overdue(l.At) {
			out = append(out, e)
		}
	}
	return out
}

// Summary is the line a pager or a stand-up needs.
func (l Lane) Summary() string {
	if len(l.Entries) == 0 {
		return "fast lane empty: nothing is both known-exploited and reachable"
	}
	var open, breached, handled int
	for _, e := range l.Entries {
		switch {
		case e.Overdue(l.At):
			breached++
		case e.State == StateMitigated || e.State == StateAccepted:
			handled++
		default:
			open++
		}
	}
	line := fmt.Sprintf("fast lane: %d entr%s — %d running, %d handled, %d past the window",
		len(l.Entries), plural(len(l.Entries)), open, handled, breached)

	if next, ok := l.Soonest(); ok {
		remaining := next.Remaining(l.At)
		if remaining > 0 {
			owner := next.Owner
			if owner == "" {
				owner = "no named owner"
			}
			line += fmt.Sprintf("; next due in %s (%s, %s)", human(remaining), next.Finding.RuleID, owner)
		}
	}
	if l.Oversubscribed {
		line += fmt.Sprintf("; the lane holds %d entries against a cap of %d — either the thresholds are wrong or the estate is, "+
			"and a fast lane this size is just the backlog with louder wording", len(l.Entries), l.Policy.MaxLaneSize)
	}
	return line
}

// Soonest is the next deadline still running.
func (l Lane) Soonest() (Entry, bool) {
	for _, e := range l.Entries {
		if !e.Overdue(l.At) && e.State != StateMitigated && e.State != StateAccepted {
			return e, true
		}
	}
	return Entry{}, false
}

// human renders a duration the way somebody reading a deadline wants it. Go's
// default runs past two days as "495h0m0s", which is technically the answer and
// practically unreadable.
func human(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d >= 48*time.Hour:
		days := int(d / (24 * time.Hour))
		hours := int((d % (24 * time.Hour)) / time.Hour)
		if hours == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd%dh", days, hours)
	case d >= time.Hour:
		d = d.Round(time.Minute)
		return fmt.Sprintf("%dh%dm", int(d/time.Hour), int((d%time.Hour)/time.Minute))
	default:
		return d.Round(time.Second).String()
	}
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// Describe renders one entry for a terminal.
func (e Entry) Describe(now time.Time) string {
	var b strings.Builder
	clock := fmt.Sprintf("%s left", human(e.Remaining(now)))
	if e.Overdue(now) {
		clock = fmt.Sprintf("OVERDUE by %s", human(now.Sub(e.DueAt)))
	} else if e.State == StateMitigated || e.State == StateAccepted {
		clock = string(e.State)
	}

	pkg := "-"
	if e.Finding.Package != nil {
		pkg = e.Finding.Package.Name + " " + e.Finding.Package.Version
	}
	fmt.Fprintf(&b, "%-14s %-12s %-28s %s\n", e.Finding.RuleID, clock, pkg, e.Owner)
	for _, r := range e.Reasons {
		fmt.Fprintf(&b, "    · %s\n", r)
	}
	fmt.Fprintf(&b, "    due %s (%s)\n", e.DueAt.UTC().Format(time.RFC3339), e.DueReason)
	fmt.Fprintf(&b, "    ledger key: %s\n", e.Key)
	if e.Fix != "" {
		fmt.Fprintf(&b, "    fix: upgrade to %s\n", e.Fix)
	}
	if e.Interim != "" {
		fmt.Fprintf(&b, "    if the fix cannot land in time: %s\n", e.Interim)
	}
	if e.Ack != nil {
		fmt.Fprintf(&b, "    %s by %s", e.Ack.State, e.Ack.By)
		if e.Ack.Note != "" {
			fmt.Fprintf(&b, " — %s", e.Ack.Note)
		}
		b.WriteString("\n")
	}
	return b.String()
}
