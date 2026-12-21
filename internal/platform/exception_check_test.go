package platform

import (
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func TestFleetExceptionReconciliation(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	plan := fleetPolicy("blue")
	days := 7
	plan.Exceptions = report.ExceptionPolicy{Maximum: &days}
	plan.Owners["api"] = "team"
	target := FleetTarget{App: "api", Workload: "worker"}
	identity := report.Identity{App: "api", Asset: "sha", Advisory: "CVE-2099-1234"}
	p := &report.Portfolio{Captured: now, Software: &report.SoftwareProof{Job: "orig"}, Findings: []report.Instance{{Identity: identity, Risk: report.Priority{Level: "High"}}}, Campaigns: []report.Campaign{{ID: "patch", Findings: []int{0}}}}
	i := 0
	events := []progressEvent{{Index: &i, Action: "exception", At: now, Until: "2027-01-03"}, {Index: &i, Action: "grant", At: now, Until: "2027-01-03"}}
	var previous fleetRecord
	run := func(count int) FleetTask {
		t.Helper()
		r, alerts, err := project(plan, target, previous, p, events, now)
		if err != nil || len(r.Tasks) != 1 || len(alerts) != count {
			t.Fatal(err, r, alerts)
		}
		previous = r
		return r.Tasks[0]
	}
	first := run(0)
	if first.ExceptionReview != "" {
		t.Fatal(first)
	}
	days = 1
	tightened := run(1)
	if tightened.ExceptionReview == "" || tightened.State != "exception granted" || tightened.Due != first.Due {
		t.Fatal(tightened)
	}
	run(0)
	days = 7
	run(0)
	p.Findings[0].Risk.Level = "Urgent"
	if run(1).ExceptionReview != exceptionChange {
		t.Fatal("lost priority escalation")
	}
	run(0)
	p.Software.Job = "renewed"
	events = nil
	current := run(1)
	if current.ExceptionReview != exceptionRenewal || current.State != "open" || current.Until != "" || current.Requested != nil {
		t.Fatal(current)
	}
	run(0)
}
