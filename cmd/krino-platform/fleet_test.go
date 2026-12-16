package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/automation"
	"github.com/radmike78/scanner/internal/platform"
)

func TestFleetHTML(t *testing.T) {
	summary := platform.FleetSummary{At: time.Now(), Tenant: "blue", Unavailable: 1}
	entry := platform.FleetEntry{Status: "expired", FleetTarget: platform.FleetTarget{Workload: "node <script>alert()</script>"}}
	entry.Tasks = []platform.FleetTask{{Priority: "Urgent", State: "open", Action: "first"}, {Priority: "High", State: "open", Action: "overdue action", Overdue: true}}
	summary.Entries = []platform.FleetEntry{entry}
	var b bytes.Buffer
	if err := renderFleet(&b, summary); err != nil {
		t.Fatal(err)
	}
	html := b.String()
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "Historical only") || !strings.Contains(html, "Incomplete coverage") || strings.Index(html, "overdue action") >= strings.Index(html, " · first") {
		t.Fatal("unsafe or confusing action order")
	}
}

func TestFleetTrialBoundToAction(t *testing.T) {
	now := time.Now().UTC()
	id := "699f18e0-b772-4b31-bbbb-8ddc310990d1"
	pin := strings.Repeat("d", 64)
	summary := platform.FleetSummary{At: now, Tenant: "alpha"}
	task := platform.FleetTask{Job: id, Campaign: pin, State: "open", Action: "demo=2"}
	task.App, task.Asset, task.Advisory, task.Component, task.Installed = "service", "guest", "CVE-2026-12345", "demo", "1"
	summary.Entries = []platform.FleetEntry{{Job: id, Status: "partial", Tasks: []platform.FleetTask{task}}}
	trial := &automation.TrialInfo{Tenant: "alpha", Target: "guest", Link: &automation.FleetLink{Job: id, Campaign: pin, App: "service"}, Component: "demo", Installed: "1", Candidate: "2", Advisory: task.Advisory, Disk: pin, Catalog: pin, Image: pin}
	r := &automation.Receipt{Trial: trial, Permit: pin, Started: now.Add(-time.Minute), Finished: now, State: "quarantined"}
	var page bytes.Buffer
	if err := renderTrials(&page, summary, r); err != nil || !strings.Contains(page.String(), "Hold for investigation") || !strings.Contains(page.String(), "Request a lab review") {
		t.Fatal(err)
	}
	for _, change := range []func(){
		func() { trial.Tenant = "other" },
		func() { trial.Link.Campaign = strings.Repeat("e", 64) },
		func() { trial.Candidate = "3" },
		func() { r.State = "guest_rehearsed" },
	} {
		original, link, state := *trial, *trial.Link, r.State
		change()
		page.Reset()
		if renderTrials(&page, summary, r) == nil || page.Len() != 0 {
			t.Fatal("misattribution or missing evidence")
		}
		*trial, *trial.Link, r.State = original, link, state
	}
}
