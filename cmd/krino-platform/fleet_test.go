package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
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
	task.App, task.Asset, task.Advisory, task.Component, task.Installed = "service", "sha256:"+pin, "CVE-2026-12345", "demo", "1"
	summary.Entries = []platform.FleetEntry{{Job: id, Status: "partial", Tasks: []platform.FleetTask{task}}}
	trial := &automation.TrialInfo{Tenant: "alpha", Target: "guest", Link: &automation.FleetLink{Artifact: task.Asset, Job: id, Campaign: pin, App: "service"}, Component: "demo", Installed: "1", Candidate: "2", Advisory: task.Advisory, Disk: pin, Catalog: pin, Image: pin}
	r := &automation.Receipt{Trial: trial, Permit: pin, Started: now.Add(-time.Minute), Finished: now, State: "quarantined"}
	checkSignedReceipt(t, r)
	var page bytes.Buffer
	if err := renderTrials(&page, summary, r); err != nil || !strings.Contains(page.String(), "Hold for investigation") || !strings.Contains(page.String(), "Request a lab review") {
		t.Fatal(err)
	}
	for _, state := range []string{"human closure", "exception"} {
		summary.Entries[0].Tasks[0].State = state
		page.Reset()
		if renderQualification(&page, summary, r, &trialReview{}) == nil || page.Len() != 0 {
			t.Fatal("qualified a closed or excepted action")
		}
	}
	summary.Entries[0].Tasks[0].State = "open"
	for _, change := range []func(){
		func() { trial.Tenant = "other" },
		func() { trial.Link.Campaign = strings.Repeat("e", 64) },
		func() { trial.Link.Artifact = "sha256:" + strings.Repeat("a", 64) },
		func() { trial.Target = "sha256:" + pin },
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

// Exercise the same signed intake as software-fleet-report, including
// a valid host label distinct from the artifact digest under review.
func checkSignedReceipt(t *testing.T, r *automation.Receipt) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(err)
	hint := sha256.Sum256(der)
	pin := fmt.Sprintf("%x", hint)
	body, err := json.Marshal(r)
	must(err)
	h := sha256.Sum256(body)
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	must(err)
	type obj = map[string]any
	bundle, err := json.Marshal(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": obj{"publicKey": obj{"hint": hint[:]}},
		"messageSignature": obj{"messageDigest": obj{"algorithm": "SHA2_256", "digest": h[:]}, "signature": sig}})
	must(err)
	d := t.TempDir()
	must(os.Chmod(d, 0700))
	put := func(n string, b []byte) { t.Helper(); must(os.WriteFile(filepath.Join(d, n), b, 0600)) }
	put("receipt.json", body)
	put("receipt.bundle", bundle)
	put("reviewer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	got, err := readTrial(d, pin)
	must(err)
	if *got.Trial.Link != *r.Trial.Link || got.Trial.Target != r.Trial.Target {
		t.Fatal("identity lost")
	}
	put("receipt.json", bytes.Replace(body, []byte("guest"), []byte("other"), 1))
	if _, err = readTrial(d, pin); err == nil {
		t.Fatal("accepted edited target")
	}
}

func TestSharedCandidate(t *testing.T) {
	s := platform.FleetSummary{Tenant: "blue"}
	for _, w := range []string{"one", "two", "historical"} {
		task := platform.FleetTask{State: "open", Job: "12345678-1234-1234-1234-123456789abc", Campaign: strings.Repeat("a", 64)}
		task.App = "inventory"
		task.Asset = "sha256:" + strings.Repeat("1", 64)
		task.Kind = "container"
		item := platform.FleetEntry{Status: "partial", FleetTarget: platform.FleetTarget{Workload: w}, Job: task.Job, Tasks: []platform.FleetTask{task, task}}
		if w == "historical" {
			item.Status = "expired"
		}
		s.Entries = append(s.Entries, item)
	}
	var buf bytes.Buffer
	if err := renderFleet(&buf, s); err != nil || strings.Count(buf.String(), "Shared image · 2 workloads") != 4 {
		t.Fatal("incorrect reuse scope", err)
	}
}

func TestLinkedNoticePage(t *testing.T) {
	entry := platform.FleetEntry{FleetTarget: platform.FleetTarget{Root: "authorized", App: "payments", Workload: "worker"}, Job: "current", Status: "partial"}
	task := platform.FleetTask{Job: "current"}
	task.App, task.Component, task.Advisory, task.Asset, task.Installed = "payments", "parser", "DEMO-42", "api", "1.0"
	entry.Tasks = []platform.FleetTask{task}
	result := platform.FleetSummary{Tenant: "alpha", At: time.Now(), Entries: []platform.FleetEntry{entry}}
	valid := platform.FleetAlert{Identity: task.Identity, Kind: "deadline_missed", Workload: "worker", Owner: "hidden-owner", Reference: "hidden-reference"}
	changed, other := valid, valid
	changed.Installed, other.Workload = "2.0", "secret"
	batches := []platform.FleetBatch{
		{Sequence: 5, Root: "authorized", Recorded: result.At, Job: "prior", Alerts: []platform.FleetAlert{valid, changed, other}},
		{Sequence: 8, Root: "different", Recorded: result.At, Job: "hidden-review", Alerts: []platform.FleetAlert{valid}},
	}
	page, err := linkedHistory(result, 2, batches)
	if err != nil || page.Through != 8 || len(page.Links) != 1 || page.Links[0].Review != "prior" {
		t.Fatalf("incorrect link: %#v %v", page, err)
	}
	var html bytes.Buffer
	if err := renderHistory(&html, result, nil, nil, page); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{html.String(), string(raw)} {
		if strings.Contains(output, "hidden") || strings.Contains(output, "secret") || !strings.Contains(output, "deadline_missed") {
			t.Fatal("wrong projection")
		}
	}
	if _, err := linkedHistory(result, 5, batches); err == nil {
		t.Fatal("accepted stale cursor")
	}
	result.Entries[0].Tasks = append(entry.Tasks, task)
	if _, err := linkedHistory(result, 2, batches); err == nil {
		t.Fatal("accepted ambiguous match")
	}
}

func TestFilteredFleetCounts(t *testing.T) {
	secret := "secret"
	result := platform.FleetSummary{Tenant: secret, Entries: []platform.FleetEntry{
		{Status: "partial", Job: secret, Tasks: []platform.FleetTask{
			{Owner: secret, Priority: "Urgent", Overdue: true, Held: true},
			{Owner: secret, State: "human closure", Priority: "Urgent", Overdue: true, Held: true},
		}},
		{Status: "expired", Tasks: []platform.FleetTask{{Owner: secret, Priority: "High"}}},
	}}
	page := &noticePage{Links: []noticeLink{{Inventory: 0, Task: 0, Review: secret}, {Inventory: 0, Task: 0, Review: secret}, {Inventory: 0, Task: 1, Review: secret}}}
	for focus, want := range map[string][2]int{"all": {3, 3}, "active": {2, 2}, "overdue": {1, 2}, "urgent": {1, 2}, "held": {1, 2}, "historical": {1, 0}} {
		got := filteredCounts(result, page, focus)
		if !validCountFocus(focus) || got.Tasks != want[0] || got.Active+got.Closed != got.Tasks || got.Linked == nil || *got.Linked != want[1] {
			t.Fatalf("%s counts %#v", focus, got)
		}
		raw, err := json.Marshal(got)
		var counts map[string]int
		if err != nil || json.Unmarshal(raw, &counts) != nil || bytes.Contains(raw, []byte(secret)) || len(counts) != 8 {
			t.Fatalf("counts only: %s", raw)
		}
	}
	if validCountFocus(secret) || filteredCounts(result, nil, "all").Linked != nil {
		t.Fatal("unknown focus or invented notice count")
	}
}

func TestCountsOptionFailsClosed(t *testing.T) {
	for _, args := range [][]string{{"--counts", ""}, {"--counts", "other"}, {"--counts", "active", "--counts", "urgent"}, {"--counts", "urgent", "--dashboard"}} {
		var buf bytes.Buffer
		err := fleet(t.Context(), append([]string{"software-fleet-report"}, args...), &buf)
		if err == nil || buf.Len() != 0 || strings.Contains(err.Error(), "database") {
			t.Fatalf("failed to reject %v before database login", args)
		}
	}
}

func TestNoticeWindow(t *testing.T) {
	read := func(_ context.Context, n int64) ([]platform.FleetBatch, error) {
		if n >= 9 {
			return nil, nil
		}
		return []platform.FleetBatch{{Sequence: n + 3}}, nil
	}
	for limit := 1; limit <= 4; limit++ {
		b, pages, more, err := collectHistory(t.Context(), read, 0, limit)
		if err != nil || pages != min(limit, 3) || len(b) != pages || more != (limit < 3) || b[pages-1].Sequence != int64(3*pages) {
			t.Fatal(b, pages, more, err)
		}
	}
	bad := func(_ context.Context, n int64) ([]platform.FleetBatch, error) {
		return []platform.FleetBatch{{Sequence: 3}}, nil
	}
	if b, _, _, err := collectHistory(t.Context(), bad, 0, 1); err == nil || b != nil {
		t.Fatal("accepted repeated boundary")
	}
}
