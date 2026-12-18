package platform

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func fleetPolicy(tenant string) FleetPlan {
	return FleetPlan{Tenant: tenant, Owners: map[string]string{}, Hours: map[string]int{"Urgent": 1, "High": 4, "Review": 24, "Routine": 168}}
}
func verifyFleet(t *testing.T, s, reader, other *Store, root string, key SoftwareAuthority, body, sig []byte, p *report.Portfolio, sign func(report.SoftwareReview) ([]byte, []byte), process func()) {
	t.Helper()
	ctx := t.Context()
	inbox := t.TempDir()
	plan := fleetPolicy("blue")
	app := p.Coverage[0].App
	plan.Owners[app] = "owner"
	plan.Targets = []FleetTarget{{root, "staging", app}}
	put := func(suffix string, b []byte) {
		if err := os.WriteFile(filepath.Join(inbox, root+suffix), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(".json", body)
	put(".sig", sig)
	for _, db := range []*Store{reader, other} {
		if _, err := db.SoftwareFleet(ctx, plan, key, inbox); err == nil {
			t.Fatal("unauthorized watcher")
		}
	}
	first, err := s.SoftwareFleet(ctx, plan, key, inbox)
	if err != nil || first.Partial != 1 || first.NewAlerts != 1 || first.Outstanding != 1 {
		t.Fatal(first, err)
	}
	again, err := s.SoftwareFleet(ctx, plan, key, inbox)
	if err != nil || again.NewAlerts != 0 || again.Queued != 0 {
		t.Fatal("repeat", again, err)
	}
	batches, err := reader.FleetNotices(ctx, 0)
	if err != nil || len(batches) != 1 || len(batches[0].Alerts) != 1 || batches[0].Alerts[0].Kind != "new_proposal" {
		t.Fatal(batches, err)
	}
	for _, check := range []struct {
		db    *Store
		after int64
	}{{other, 0}, {reader, batches[0].Sequence}} {
		result, err := check.db.FleetNotices(ctx, check.after)
		if err != nil || len(result) != 0 {
			t.Fatal("leaked or repeated", result, err)
		}
	}
	put(".sig", append(sig, '!'))
	if r, err := s.SoftwareFleet(ctx, plan, key, inbox); err != nil || r.Unavailable != 1 || r.NewAlerts != 0 {
		t.Fatal("bad inbox", r, err)
	}
	bad := key
	bad.Pin = strings.Repeat("0", 64)
	if r, err := reader.SoftwareFleet(ctx, plan, bad, ""); err != nil || r.Partial != 0 || r.Unavailable != 1 {
		t.Fatal("untrusted report", r, err)
	}
	// A new signed feed changes both priority and remediation. Repeating it
	// must not reset the clock or re-emit the same notices.
	c, err := reader.SoftwareContext(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	a := c.Review
	a.Issued = time.Now().UTC().Truncate(time.Second)
	a.Expires = a.Issued.Add(time.Hour)
	a.Feed = strings.Repeat("f", 64)
	a.Source = "Updated review fixture"
	a.Observations = []report.Observation{{Component: "abc", Installed: "2", Advisory: "EXAMPLE-1", Severity: "critical", Disposition: "affected", Proposal: "demo=4", Context: &report.RiskContext{Advisory: &report.AdvisoryFacts{Observed: a.Issued, Reference: "test bulletin", Fix: "vendor_patch"}}}}
	next, signature := sign(a)
	put(".json", next)
	put(".sig", signature)
	if r, err := s.SoftwareFleet(ctx, plan, key, inbox); err != nil || r.Queued != 1 || r.Partial != 0 {
		t.Fatal(r, err)
	}
	// A draining process hands the signed update to a different worker
	// without publishing a provisional campaign or retaining write access.
	interrupted, err := database(t, "work_b").Register(ctx, Budget{CPU: 250, Memory: 128})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := interrupted.claim(ctx)
	if err != nil || lease == nil {
		t.Fatal("no lease", err)
	}
	if err = interrupted.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if err = s.Reap(ctx); err != nil {
		t.Fatal(err)
	}
	if err = interrupted.finish(ctx, lease, nil, nil); !errors.Is(err, lost) {
		t.Fatal("stale worker retained lease", err)
	}
	if r, err := s.SoftwareFleet(ctx, plan, key, inbox); err != nil || r.Pending != 1 || r.Partial != 0 || r.NewAlerts != 0 {
		t.Fatal("retry presented as current", r, err)
	}
	time.Sleep(2100 * time.Millisecond)
	process()
	t.Log("Interrupted signed fleet job reclaimed by second worker, stale lease rejected")
	updated, err := s.SoftwareFleet(ctx, plan, key, inbox)
	if err != nil || updated.NewAlerts != 2 || updated.Partial != 1 || updated.Urgent != 1 {
		t.Fatal(updated, err)
	}
	task := updated.Entries[0].Tasks[0]
	if task.Action != "demo=4" || !task.First.Equal(first.Entries[0].Tasks[0].First) || !task.Due.Before(first.Entries[0].Tasks[0].Due) {
		t.Fatal(task)
	}
	delta, err := reader.FleetNotices(ctx, batches[0].Sequence)
	if err != nil || len(delta) != 1 || len(delta[0].Alerts) != 2 || delta[0].Alerts[0].Kind != "priority_changed" || delta[0].Alerts[1].Kind != "reported_patch" {
		t.Fatal(delta, err)
	}
	if r, err := s.SoftwareFleet(ctx, plan, key, inbox); err != nil || r.NewAlerts != 0 || r.Queued != 0 {
		t.Fatal("replay", r, err)
	}
	verifyContinuousFleet(t, s, reader, other, plan, key, inbox)
	plan.Targets = append(plan.Targets, plan.Targets[0])
	if _, err := s.SoftwareFleet(ctx, plan, key, inbox); err == nil {
		t.Fatal("duplicate root")
	}
}

func TestFleetPolicyAndClock(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	plan := fleetPolicy("blue")
	root := "00112233-4455-6677-8899-aabbccddeeff"
	target := FleetTarget{root, "workload", "app"}
	plan.Targets = []FleetTarget{target}
	plan.Owners["app"] = "team"
	if !plan.valid("blue") || plan.valid("green") {
		t.Fatal("tenant")
	}
	plan.Hours["High"] = 0
	if plan.valid("blue") {
		t.Fatal("zero deadline")
	}
	plan.Hours["High"] = 4
	plan.Targets[0].Root = "../../secret"
	if plan.valid("blue") {
		t.Fatal("path accepted")
	}
	plan.Targets[0] = target
	var p report.Portfolio
	p.Captured = now.Add(-4 * time.Hour)
	p.Software = &report.SoftwareProof{Job: "signed"}
	f := report.Instance{}
	f.App = "app"
	f.Advisory = "EXAMPLE"
	f.Risk.Level = "High"
	p.Findings = []report.Instance{f}
	p.Campaigns = []report.Campaign{{ID: "new", Action: "demo=3", Findings: []int{0}, Blocks: []string{"review"}}}
	p.Software.Notices = []report.SoftwareNotice{{Identity: f.Identity, Change: "new_proposal", FixPath: "vendor_backport", Reference: "support"}}
	i := 0
	progress := []progressEvent{{Index: &i, Action: "assign", Owner: "ops", Due: "2027-02-01"}, {Index: &i, Action: "grant", Until: "2026-12-31"}}
	prev, a, err := project(plan, target, fleetRecord{}, &p, progress, now.Add(-time.Second))
	if err != nil || len(a) != 1 || a[0].Kind != "reported_patch" || prev.Tasks[0].Owner != "ops" || !prev.Tasks[0].Held || !prev.Tasks[0].Due.Equal(now) {
		t.Fatal(prev, a, err)
	}
	late, a, err := project(plan, target, prev, nil, nil, now)
	if err != nil || len(a) != 2 || a[0].Kind != "exception_expired" || a[1].Kind != "deadline_missed" {
		t.Fatal(a, err)
	}
	_, a, err = project(plan, target, late, &p, progress, now)
	if err != nil || len(a) != 0 {
		t.Fatal("duplicated", a, err)
	}
	p.Software = &report.SoftwareProof{Job: "updated"}
	p.Captured = now
	p.Findings[0].Risk.Level = "Routine"
	updated, _, err := project(plan, target, late, &p, nil, now)
	if err != nil || !updated.Tasks[0].Overdue || updated.Tasks[0].State != "open" || updated.Tasks[0].Owner != "team" {
		t.Fatal("reset SLA or transferred authority", updated)
	}
	p.Findings = nil
	p.Campaigns = nil
	absent, _, err := project(plan, target, updated, &p, nil, now)
	if err != nil || !absent.Tasks[0].Missing || !absent.Tasks[0].Overdue {
		t.Fatal("absence treated as closure")
	}
}

func TestInvalidPolicyFile(t *testing.T) {
	var p FleetPlan
	if json.Unmarshal([]byte(`{"tenant":"blue","tenant":"green"}`), &p) == nil {
		t.Fatal("duplicate key")
	}
	if _, err := (&Store{}).SoftwareFleet(canceledContext(), p, SoftwareAuthority{}, ""); err == nil {
		t.Fatal("cancelled cycle")
	}
}
func canceledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
