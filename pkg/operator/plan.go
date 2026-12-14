// Package operator holds the decisions the Krino operator makes, kept as pure
// functions so they can be tested without a cluster.
//
// The controller wiring (managers, informers, owned Jobs and DaemonSets) is
// mechanical and belongs with controller-runtime. What is worth writing down
// and testing is the judgement: when VM scanning is offered at all, when an
// agent may leave learn mode, when an exception stops silencing a finding, and
// how a scan's results become the handful of numbers a `kubectl get scans` row
// shows.
package operator

import (
	"fmt"
	"math"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/report"
)

// VMAPIGroups are the API groups that indicate a cluster runs virtual
// machines. Their absence is how the operator knows not to install VM
// components, request VM permissions, or say the word "VM" anywhere in its
// output — a customer running only containers should never see VM wording.
var VMAPIGroups = []string{"kubevirt.io", "cdi.kubevirt.io"}

// VMSupport reports whether VM scanning should be offered, given the API groups
// the cluster actually serves.
func VMSupport(served []string) bool {
	for _, g := range served {
		for _, want := range VMAPIGroups {
			if strings.EqualFold(g, want) {
				return true
			}
		}
	}
	return false
}

// TargetDecision is what the operator does with one target in a Scan.
type TargetDecision struct {
	Target  v1alpha1.Target
	Skipped bool
	// Reason is surfaced as a condition. A target that cannot run is reported,
	// never dropped silently and never failed loudly: an operator that fails a
	// whole scan because one optional target does not apply is an operator
	// people stop scheduling.
	Reason string
}

// PlanTargets decides which targets can run on this cluster.
func PlanTargets(spec v1alpha1.ScanSpec, vmSupport bool) []TargetDecision {
	out := make([]TargetDecision, 0, len(spec.Targets))
	for _, t := range spec.Targets {
		d := TargetDecision{Target: t}
		if t.VirtualMachines != nil && !vmSupport {
			d.Skipped = true
			d.Reason = "this cluster serves no virtual machine API, so the VM target was ignored"
		}
		out = append(out, d)
	}
	return out
}

// EnforceAllowed reports whether an agent may move from learn mode to enforce.
// Two weeks of baselining before the first alert is the design; letting an
// operator flip to enforce on day one would reproduce exactly the alert fatigue
// this tool exists to avoid, so the decision is in code rather than in a
// README.
func EnforceAllowed(spec v1alpha1.AgentSpec, installedAt, now time.Time) (bool, string) {
	learn := spec.LearnDuration.Duration
	if learn <= 0 {
		learn = 14 * 24 * time.Hour
	}
	ready := installedAt.Add(learn)
	if now.Before(ready) {
		return false, fmt.Sprintf("still baselining: enforce becomes available %s (after %s of learning)",
			ready.UTC().Format(time.RFC3339), learn)
	}
	return true, ""
}

// ExceptionState classifies an exception by its expiry. Expiring is its own
// state so a review lands before the silence lapses rather than after.
const ExpiringWindow = 14 * 24 * time.Hour

// ExceptionState returns active, expiring or expired.
func ExceptionState(spec v1alpha1.ExceptionSpec, now time.Time) string {
	switch {
	case !now.Before(spec.ExpiresAt.Time):
		return "expired"
	case spec.ExpiresAt.Time.Sub(now) <= ExpiringWindow:
		return "expiring"
	default:
		return "active"
	}
}

// Silences reports whether an exception still suppresses findings. An expired
// exception silences nothing: its findings return to the queue by themselves,
// which is the only way an exception ledger stays honest.
func Silences(spec v1alpha1.ExceptionSpec, now time.Time) bool {
	return ExceptionState(spec, now) != "expired"
}

// SummarizeScan turns scan results into the status a `kubectl get scans` row
// shows. The columns are act-now and coverage, never a total finding count:
// a four-digit number in the first column teaches people to stop looking.
func SummarizeScan(findings []finding.Finding, estate report.Estate, cov map[string]correlate.Coverage, fresh *feed.Report) v1alpha1.ScanStatus {
	s := report.Summarize(findings)

	var drift int
	for _, f := range findings {
		if f.Drift {
			drift++
		}
	}

	watched := 0
	for _, c := range cov {
		if c.Observed {
			watched++
		}
	}
	// The API uses int32 counters even on 64-bit controllers. A saturated
	// summary must carry an explicit coverage gap instead of wrapping to zero.
	clipped := false
	count := func(n int) int32 {
		if n < 0 {
			clipped = true
			return 0
		}
		if n > math.MaxInt32 {
			clipped = true
			return math.MaxInt32
		}
		return int32(n)
	}
	total := int(count(estate.RunningContainers))
	vms := int(count(estate.RunningVMs))
	if vms > math.MaxInt32-total {
		clipped = true
		total = math.MaxInt32
	} else {
		total += vms
	}
	if total == 0 {
		total = watched
	}

	status := v1alpha1.ScanStatus{
		Estate: v1alpha1.EstateStatus{
			Images:            count(estate.Images),
			RunningContainers: count(estate.RunningContainers),
			VMDisks:           count(estate.VMDisks),
			RunningVMs:        count(estate.RunningVMs),
			Nodes:             count(estate.Nodes),
			Windows:           estate.Windows,
		},
		Findings: v1alpha1.FindingCounts{
			Total:      count(s.Total),
			ActNow:     count(s.Act),
			Scheduled:  count(s.Schedule),
			Monitored:  count(s.Monitor),
			Suppressed: count(s.Suppressed),
			Unobserved: count(s.Unobserved),
			Drift:      count(drift),
		},
		Coverage: v1alpha1.CoverageStatus{
			WorkloadsWatched: count(watched),
			WorkloadsTotal:   count(total),
			Summary:          fmt.Sprintf("%d/%d", watched, total),
			Gaps:             coverageGaps(cov, estate),
		},
	}

	if clipped {
		status.Coverage.Summary = "unavailable"
		status.Coverage.Gaps = append(status.Coverage.Gaps, "Counts outside the API range were clipped. Review the full assessment.")
	}
	if fresh != nil {
		status.DataFreshness = freshness(*fresh)
	}
	return status
}

func coverageGaps(cov map[string]correlate.Coverage, estate report.Estate) []string {
	var gaps []string
	if estate.Windows {
		var windowsWatched bool
		for _, c := range cov {
			if c.Observed {
				windowsWatched = true
				break
			}
		}
		if !windowsWatched {
			gaps = append(gaps, "Windows assets have no sensor: their findings are ranked without reachability, never demoted for looking idle")
		}
	}
	for id, c := range cov {
		if c.Lossy {
			gaps = append(gaps, "runtime data for "+id+" was incomplete: the agent shed load, so absence of evidence there proves nothing")
		}
		if c.LearnMode {
			gaps = append(gaps, "agent for "+id+" is still baselining and routes no alerts")
		}
	}
	return gaps
}

func freshness(r feed.Report) v1alpha1.FreshnessStatus {
	var out v1alpha1.FreshnessStatus
	for _, a := range r.Assessments {
		out.SourcesTotal++
		switch a.Status {
		case feed.StatusStale:
			out.Stale = append(out.Stale, a.Source.ID)
		case feed.StatusNever:
			out.NeverSynced = append(out.NeverSynced, a.Source.ID)
		default:
			out.SourcesFresh++
		}
	}
	return out
}

// ScanFailed reports whether a finished scan should be marked failed, given the
// gate the Scan asked for. Gating on act-now rather than on a severity count is
// what makes a pipeline gate people keep instead of disable.
func ScanFailed(spec v1alpha1.ScanSpec, counts v1alpha1.FindingCounts) (bool, string) {
	switch spec.FailOn {
	case "actNow":
		if counts.ActNow > 0 {
			return true, fmt.Sprintf("%d finding(s) need action now", counts.ActNow)
		}
	case "schedule":
		if n := counts.ActNow + counts.Scheduled; n > 0 {
			return true, fmt.Sprintf("%d finding(s) at or above schedule", n)
		}
	}
	return false, ""
}

// Condition builds a status condition.
func Condition(kind, status, reason, message string, now time.Time) metav1.Condition {
	return metav1.Condition{
		Type:               kind,
		Status:             metav1.ConditionStatus(status),
		Reason:             reason,
		Message:            message,
		LastTransitionTime: metav1.NewTime(now),
	}
}
