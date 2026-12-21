package platform

import (
	"testing"
	"time"
)

func TestFleetAdvanceNotice(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	target := FleetTarget{App: "billing", Workload: "api"}
	prev := fleetRecord{FleetTarget: target, Job: "activity", Tasks: []FleetTask{{Owner: "team", State: "exception granted", Until: "2026-12-15", Due: now.Add(24 * time.Hour)}}}
	plan := FleetPlan{Remind: 24}
	for _, step := range []struct {
		hour int
		want string
	}{{-1, "exception_review"}, {0, "deadline_approaching"}, {1, ""}, {24, "exception_expiring deadline_missed"}, {25, ""}, {48, "exception_expired"}, {49, ""}} {
		rec, alerts, err := project(plan, target, prev, nil, nil, now.Add(time.Duration(step.hour)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, a := range alerts {
			if got != "" {
				got += " "
			}
			got += a.Kind
		}
		if got != step.want {
			t.Fatalf("hour %d got %q", step.hour, got)
		}
		prev = rec
	}
}
