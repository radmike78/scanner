// Package owner answers the question that decides whether a finding is ever
// fixed: whose is it, and by when?
//
// The most common failure in vulnerability programmes is not a bad scanner. It
// is a good scanner whose findings sit in a security queue with nobody
// accountable, while the engineers who could fix them work somewhere else
// entirely. Tools in this category routinely produce duplicate tickets,
// conflicting severities, and tickets with no owner at all.
//
// Two decisions here follow from the rest of this repository:
//
//   - Work is grouped by fix, not by finding. One base image bump that clears
//     143 findings across four workloads is one ticket, not 143. Ticket keys
//     are therefore derived from the remediation, which is also what makes
//     them stable across rescans.
//   - Due dates come from what the finding needs doing about it, not from its
//     severity. A CVSS 9.8 in code that never loads does not deserve the same
//     clock as a KEV entry in a process holding a listening socket.
package owner

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// Source records where an owner came from, so a wrong assignment can be traced
// to the rule that made it instead of being argued about.
type Source string

const (
	SourceWorkloadAnnotation  Source = "workload_annotation"
	SourceNamespaceAnnotation Source = "namespace_annotation"
	SourceImageLabel          Source = "image_label"
	SourceNamespaceMap        Source = "namespace_map"
	SourceDefault             Source = "default"
	SourceNone                Source = "unassigned"
)

// OwnerAnnotation is the annotation this tool reads first. A team that has
// labelled its workloads should never be second-guessed by a heuristic.
const OwnerAnnotation = "krino.dev/owner"

// ImageAuthorLabel is the OCI standard label, used when nothing better exists.
const ImageAuthorLabel = "org.opencontainers.image.authors"

// Assignment is who owns a finding and how that was decided.
type Assignment struct {
	Owner  string `json:"owner"`
	Source Source `json:"source"`
	// Confident is false when the owner was guessed from a fallback rather than
	// declared. Unconfident assignments are still routed — an imperfect owner
	// beats an unowned queue — but they are marked so the first reply can be
	// "not ours" without anyone feeling accused.
	Confident bool `json:"confident"`
}

// Resolver maps assets to owners.
type Resolver struct {
	// NamespaceOwners maps a namespace to a team. Platform teams usually have
	// this list already, in a spreadsheet or a terraform file.
	NamespaceOwners map[string]string
	// Default is used when nothing else matches. An empty default means
	// findings can end up unassigned, which the report then says out loud.
	Default string
}

// For resolves the owner of an asset.
func (r Resolver) For(a *asset.Asset) Assignment {
	if a == nil {
		return r.fallback()
	}
	if v := a.Labels[OwnerAnnotation]; v != "" {
		return Assignment{Owner: v, Source: SourceWorkloadAnnotation, Confident: true}
	}
	if a.Workload != nil {
		if v := r.NamespaceOwners[a.Workload.Namespace]; v != "" {
			return Assignment{Owner: v, Source: SourceNamespaceMap, Confident: true}
		}
		// A workload's service account often names the team that deployed it,
		// and it is more specific than the namespace.
		if sa := a.Workload.ServiceAccount; sa != "" && sa != "default" {
			return Assignment{Owner: sa, Source: SourceNamespaceAnnotation, Confident: false}
		}
		if ns := a.Workload.Namespace; ns != "" {
			return Assignment{Owner: ns, Source: SourceNamespaceAnnotation, Confident: false}
		}
	}
	if v := a.Labels[ImageAuthorLabel]; v != "" {
		return Assignment{Owner: v, Source: SourceImageLabel, Confident: false}
	}
	return r.fallback()
}

func (r Resolver) fallback() Assignment {
	if r.Default != "" {
		return Assignment{Owner: r.Default, Source: SourceDefault, Confident: false}
	}
	return Assignment{Source: SourceNone}
}

// SLA is how long each action bucket has. Durations are per action rather than
// per severity, which is the whole point: "patch all criticals in 30 days"
// is the policy that made people stop trusting vulnerability teams.
type SLA struct {
	ActNow   time.Duration `json:"act_now"`
	Schedule time.Duration `json:"schedule"`
	// Monitor has no clock. There is nothing to do today, and a due date on
	// something nobody can action is a lie that expires.
	ExposedMultiplier float64 `json:"exposed_multiplier"`
}

// DefaultSLA gives a week for act-now work and a quarter for scheduled work,
// halved for internet-facing workloads.
func DefaultSLA() SLA {
	return SLA{
		ActNow:            7 * 24 * time.Hour,
		Schedule:          90 * 24 * time.Hour,
		ExposedMultiplier: 0.5,
	}
}

// Due returns the deadline for a finding, and whether it has one at all.
func (s SLA) Due(f finding.Finding, a *asset.Asset, from time.Time) (time.Time, bool) {
	if f.Score == nil {
		return time.Time{}, false
	}
	var window time.Duration
	switch f.Score.Action {
	case finding.ActionAct:
		window = s.ActNow
	case finding.ActionSchedule:
		window = s.Schedule
	default:
		return time.Time{}, false
	}
	if s.ExposedMultiplier > 0 && a != nil && a.Workload != nil && a.Workload.Exposure == asset.ExposureInternet {
		window = time.Duration(float64(window) * s.ExposedMultiplier)
	}
	return from.Add(window), true
}

// WorkItem is one unit of work routed to one team: a fix, its deadline, and
// every finding it closes.
type WorkItem struct {
	// Key is stable across rescans, because it is derived from the change to
	// make rather than from the findings that prompted it. That is what stops
	// a rescan from opening a second ticket for work already in progress.
	Key      string     `json:"key"`
	Title    string     `json:"title"`
	Owner    Assignment `json:"owner"`
	Action   string     `json:"action"`
	Findings []string   `json:"findings"`
	Assets   []string   `json:"assets"`
	// Clears is how many findings this one change closes.
	Clears int `json:"clears"`
	// KnownExploited and InternetFacing are why it is urgent, kept as facts
	// rather than folded into a severity label.
	KnownExploited bool       `json:"known_exploited,omitempty"`
	InternetFacing bool       `json:"internet_facing,omitempty"`
	DueAt          *time.Time `json:"due_at,omitempty"`
	FirstSeen      time.Time  `json:"first_seen,omitempty"`
}

// Overdue reports whether the deadline has passed.
func (w WorkItem) Overdue(now time.Time) bool {
	return w.DueAt != nil && now.After(*w.DueAt)
}

// Route groups findings into work items by fix and owner. Findings with
// nothing to do about them (monitored, suppressed) produce no work.
func Route(findings []finding.Finding, assets map[string]*asset.Asset, r Resolver, sla SLA, now time.Time) []WorkItem {
	byKey := map[string]*WorkItem{}
	var order []string

	for _, f := range findings {
		if f.Score == nil {
			continue
		}
		switch f.Score.Action {
		case finding.ActionAct, finding.ActionSchedule:
		default:
			continue
		}
		a := assets[f.Asset]
		assignment := r.For(a)
		key := workKey(f, assignment)

		item, ok := byKey[key]
		if !ok {
			item = &WorkItem{
				Key:       key,
				Title:     title(f),
				Owner:     assignment,
				Action:    string(f.Score.Action),
				FirstSeen: firstSeen(f, now),
			}
			byKey[key] = item
			order = append(order, key)
		}
		item.Findings = appendUnique(item.Findings, f.RuleID)
		item.Assets = appendUnique(item.Assets, f.Asset)
		item.Clears++
		if f.Threat.Exploited() {
			item.KnownExploited = true
		}
		if a != nil && a.Workload != nil && a.Workload.Exposure == asset.ExposureInternet {
			item.InternetFacing = true
		}
		// The whole item inherits the tightest deadline any of its findings
		// carries: a bundle of work is as urgent as its most urgent part.
		if due, ok := sla.Due(f, a, item.FirstSeen); ok {
			if item.DueAt == nil || due.Before(*item.DueAt) {
				d := due
				item.DueAt = &d
			}
		}
		if f.Score.Action == finding.ActionAct {
			item.Action = string(finding.ActionAct)
		}
	}

	out := make([]WorkItem, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Clears != out[j].Clears {
			return out[i].Clears > out[j].Clears
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// workKey identifies the change to make. Findings that share a remediation on
// the same owner's plate collapse into one item; the same fix owned by two
// teams stays two items, because two tickets are correct there.
func workKey(f finding.Finding, a Assignment) string {
	owner := a.Owner
	if owner == "" {
		owner = "unassigned"
	}
	switch {
	case f.Package != nil && f.FixedVersion != "":
		return fmt.Sprintf("%s|upgrade|%s|%s", owner, f.Package.Name, f.FixedVersion)
	case f.Package != nil:
		return fmt.Sprintf("%s|mitigate|%s|%s", owner, f.Package.Name, f.RuleID)
	default:
		return fmt.Sprintf("%s|rule|%s", owner, f.RuleID)
	}
}

func title(f finding.Finding) string {
	if f.Package == nil {
		return f.RuleID
	}
	if f.FixedVersion != "" {
		if f.Drift {
			return fmt.Sprintf("Update %s to %s where it is installed at runtime", f.Package.Name, f.FixedVersion)
		}
		return fmt.Sprintf("Upgrade %s %s → %s", f.Package.Name, f.Package.Version, f.FixedVersion)
	}
	return fmt.Sprintf("Mitigate %s in %s (no fix available)", f.RuleID, f.Package.Name)
}

func firstSeen(f finding.Finding, now time.Time) time.Time {
	if !f.FirstSeen.IsZero() {
		return f.FirstSeen
	}
	return now
}

// Unassigned returns the work nobody owns. It is reported separately and
// loudly: an unowned queue is the failure mode, not an edge case.
func Unassigned(items []WorkItem) []WorkItem {
	var out []WorkItem
	for _, w := range items {
		if w.Owner.Owner == "" {
			out = append(out, w)
		}
	}
	return out
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}

// Summary is a one-line routing report.
func Summary(items []WorkItem, now time.Time) string {
	var overdue, unowned, clears int
	teams := map[string]bool{}
	for _, w := range items {
		clears += w.Clears
		if w.Overdue(now) {
			overdue++
		}
		if w.Owner.Owner == "" {
			unowned++
			continue
		}
		teams[w.Owner.Owner] = true
	}
	line := fmt.Sprintf("%d fix(es) clearing %d finding(s) across %d team(s)", len(items), clears, len(teams))
	if overdue > 0 {
		line += fmt.Sprintf("; %d past its deadline", overdue)
	}
	if unowned > 0 {
		line += fmt.Sprintf("; %d with no owner — route these before anything else", unowned)
	}
	return line
}

// TeamLoad is per-team work, for the question every platform lead asks first.
func TeamLoad(items []WorkItem) map[string]int {
	out := map[string]int{}
	for _, w := range items {
		name := w.Owner.Owner
		if name == "" {
			name = "unassigned"
		}
		out[name]++
	}
	return out
}

// DedupeKeys returns the stable keys, for a ticket system to match against.
func DedupeKeys(items []WorkItem) []string {
	out := make([]string, 0, len(items))
	for _, w := range items {
		out = append(out, strings.ReplaceAll(w.Key, "|", "/"))
	}
	return out
}
