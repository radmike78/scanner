package operator

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1alpha1 "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/report"
)

var now = time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)

func TestVMSupportFollowsWhatTheClusterServes(t *testing.T) {
	if VMSupport([]string{"apps", "batch", "networking.k8s.io"}) {
		t.Fatal("VM support reported on a cluster with no VM API")
	}
	if !VMSupport([]string{"apps", "kubevirt.io"}) {
		t.Fatal("VM support not detected where the VM API is served")
	}
}

func TestAVMTargetOnAContainerOnlyClusterIsSkippedNotFailed(t *testing.T) {
	spec := v1alpha1.ScanSpec{Targets: []v1alpha1.Target{
		{Workloads: &v1alpha1.WorkloadSelector{Namespaces: []string{"payments"}}},
		{VirtualMachines: &v1alpha1.VMSelector{Namespaces: []string{"finance"}}},
	}}
	got := PlanTargets(spec, false)
	if got[0].Skipped {
		t.Fatal("the workload target was skipped")
	}
	if !got[1].Skipped {
		t.Fatal("a VM target was planned on a cluster with no VM API")
	}
	if !strings.Contains(got[1].Reason, "no virtual machine API") {
		t.Fatalf("reason = %q, want it stated rather than silently dropped", got[1].Reason)
	}
}

func TestEnforceIsRefusedUntilTheBaselineExists(t *testing.T) {
	spec := v1alpha1.AgentSpec{Mode: "enforce", LearnDuration: metav1.Duration{Duration: 14 * 24 * time.Hour}}
	installed := now.Add(-3 * 24 * time.Hour)

	ok, why := EnforceAllowed(spec, installed, now)
	if ok {
		t.Fatal("enforce allowed three days in: alerting before a baseline exists is the failure this design avoids")
	}
	if !strings.Contains(why, "baselining") {
		t.Fatalf("reason = %q, want it to say why", why)
	}

	if ok, _ := EnforceAllowed(spec, now.Add(-15*24*time.Hour), now); !ok {
		t.Fatal("enforce still refused after the learn window elapsed")
	}
}

func TestEnforceUsesADefaultLearnWindowWhenNoneIsSet(t *testing.T) {
	spec := v1alpha1.AgentSpec{Mode: "enforce"}
	if ok, _ := EnforceAllowed(spec, now.Add(-24*time.Hour), now); ok {
		t.Fatal("an unset learn duration defaulted to zero: that is alerting from day one")
	}
}

func TestExceptionsExpireAndStopSilencing(t *testing.T) {
	spec := func(d time.Duration) v1alpha1.ExceptionSpec {
		return v1alpha1.ExceptionSpec{ExpiresAt: metav1.NewTime(now.Add(d))}
	}
	cases := map[time.Duration]string{
		90 * 24 * time.Hour: "active",
		10 * 24 * time.Hour: "expiring",
		-time.Hour:          "expired",
	}
	for d, want := range cases {
		if got := ExceptionState(spec(d), now); got != want {
			t.Fatalf("expiry in %s = %q, want %q", d, got, want)
		}
	}
	if Silences(spec(-time.Hour), now) {
		t.Fatal("an expired exception is still silencing findings; they must return to the queue on their own")
	}
	if !Silences(spec(10*24*time.Hour), now) {
		t.Fatal("an exception about to expire stopped silencing early")
	}
}

func TestScanStatusLeadsWithWhatToDoNotWithATotal(t *testing.T) {
	findings := []finding.Finding{
		{ID: "a", Score: &finding.Score{Action: finding.ActionAct}},
		{ID: "b", Score: &finding.Score{Action: finding.ActionSchedule}, Drift: true},
		{ID: "c", Score: &finding.Score{Action: finding.ActionSuppress}},
		{ID: "d", Score: &finding.Score{Action: finding.ActionMonitor}, Reachability: finding.ReachabilityUnobserved},
	}
	estate := report.Estate{Images: 12, RunningContainers: 30, Windows: true}
	cov := map[string]correlate.Coverage{
		"running_container:a": {Observed: true},
		"running_container:b": {Observed: true, Lossy: true},
	}
	status := SummarizeScan(findings, estate, cov, nil)

	if status.Findings.ActNow != 1 || status.Findings.Total != 4 {
		t.Fatalf("counts = %+v", status.Findings)
	}
	if status.Findings.Drift != 1 {
		t.Fatalf("drift = %d, want 1", status.Findings.Drift)
	}
	if status.Findings.Unobserved != 1 {
		t.Fatalf("unobserved = %d, want it reported next to the rest", status.Findings.Unobserved)
	}
	if status.Coverage.Summary != "2/30" {
		t.Fatalf("coverage summary = %q, want watched/total", status.Coverage.Summary)
	}
	joined := strings.Join(status.Coverage.Gaps, " | ")
	if !strings.Contains(joined, "shed load") {
		t.Fatalf("gaps = %q, want the lossy window named", joined)
	}
}

func TestStaleAndNeverSyncedSourcesReachTheStatus(t *testing.T) {
	sources := []feed.Source{
		{ID: "osv", Name: "OSV", Cadence: time.Hour, MaxStaleness: 24 * time.Hour},
		{ID: "msrc", Name: "MSRC", Cadence: 6 * time.Hour, MaxStaleness: 48 * time.Hour},
		{ID: "nvd", Name: "NVD", Cadence: 2 * time.Hour, MaxStaleness: 7 * 24 * time.Hour},
	}
	states := []feed.State{
		{SourceID: "osv", LastSuccess: now.Add(-10 * time.Minute)},
		{SourceID: "msrc", LastSuccess: now.Add(-30 * 24 * time.Hour)},
	}
	rep := feed.Assess(sources, states, now)
	status := SummarizeScan(nil, report.Estate{}, nil, &rep)

	if status.DataFreshness.SourcesTotal != 3 || status.DataFreshness.SourcesFresh != 1 {
		t.Fatalf("freshness = %+v", status.DataFreshness)
	}
	if len(status.DataFreshness.Stale) != 1 || status.DataFreshness.Stale[0] != "msrc" {
		t.Fatalf("stale = %v, want msrc", status.DataFreshness.Stale)
	}
	if len(status.DataFreshness.NeverSynced) != 1 || status.DataFreshness.NeverSynced[0] != "nvd" {
		t.Fatalf("never synced = %v, want nvd reported separately: unscanned is not clean", status.DataFreshness.NeverSynced)
	}
}

func TestScanGatesOnActionNotSeverity(t *testing.T) {
	counts := v1alpha1.FindingCounts{Total: 300, ActNow: 0, Scheduled: 12}
	if failed, _ := ScanFailed(v1alpha1.ScanSpec{FailOn: "actNow"}, counts); failed {
		t.Fatal("a scan with nothing to act on failed the gate")
	}
	failed, msg := ScanFailed(v1alpha1.ScanSpec{FailOn: "schedule"}, counts)
	if !failed || !strings.Contains(msg, "12") {
		t.Fatalf("failed=%v msg=%q, want the schedule gate to trip and say how many", failed, msg)
	}
	if failed, _ := ScanFailed(v1alpha1.ScanSpec{}, counts); failed {
		t.Fatal("a scan with no gate configured failed anyway")
	}
}

func TestStatusSaturationIsExplicit(t *testing.T) {
	const limit = 1<<31 - 1
	s := SummarizeScan(nil, report.Estate{RunningContainers: limit, RunningVMs: 1, Images: -1}, nil, nil)
	if s.Estate.Images != 0 || s.Coverage.WorkloadsTotal != limit || s.Coverage.Summary != "unavailable" || len(s.Coverage.Gaps) == 0 {
		t.Fatal("inaccurate coverage")
	}
}
