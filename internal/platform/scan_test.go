package platform

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/report"
)

func verifyScanQueue(t *testing.T, s *Store) {
	ctx := t.Context()
	key := strings.Repeat("a", 64)
	other := database(t, "app_b")
	reader := database(t, "read_a")
	img := registry.Image{Platform: "linux/amd64", Tag: "one", Digest: "sha256:" + strings.Repeat("8", 64)}
	c := registry.Discovery{ID: "approved", Host: "offline.invalid", State: "connected", Repositories: []registry.Repository{{Name: "team/tool", State: "connected", Images: []registry.Image{img}}}}
	raw, _ := json.Marshal(c)
	if _, e := s.db.ExecContext(ctx, "select krino.record_registry('approved',600,$1)", string(raw)); e != nil {
		t.Fatal(e)
	}
	var capture string
	if e := s.db.QueryRowContext(ctx, "select v->>'seq' from krino.registry_history('approved') v").Scan(&capture); e != nil {
		t.Fatal(e)
	}
	v := imageaudit.Selection{Image: imageaudit.Image{Application: "Release", Digest: img.Digest, Platform: img.Platform}, Mode: "adaptive", Policy: key, Engines: []string{"krino"}}
	link := ScanLink{Registry: c.ID, Authority: c.Host, Capture: capture, Repository: "team/tool", Image: img}
	req := ScanRequest{Selection: v, Links: []ScanLink{link}}
	until := time.Now().Add(time.Minute * 5)
	for _, bad := range []func(*ScanLink){
		func(l *ScanLink) { l.Repository = "wrong" }, func(l *ScanLink) { l.Authority = "wrong" }, func(l *ScanLink) { l.Image.Tag = "other" },
		func(l *ScanLink) { l.Capture = "0" }, func(l *ScanLink) { l.Image.Platform = "linux/arm64" },
	} {
		b := link
		bad(&b)
		if _, e := s.QueueScans(ctx, key, []ScanRequest{{Selection: v, Links: []ScanLink{b}}}, 0, until); e == nil {
			t.Fatal("scope substitution")
		}
	}
	if _, e := other.QueueScans(ctx, key, []ScanRequest{req}, 0, until); e == nil {
		t.Fatal("cross tenant enqueue")
	}
	if _, e := reader.ClaimScan(ctx, key); e == nil {
		t.Fatal("read-only worker")
	}
	next := ScanRequest{Selection: v}
	next.Selection.Image.Digest = "sha256:" + strings.Repeat("7", 64)
	ids, e := s.QueueScans(ctx, key, []ScanRequest{req, next}, 0, until)
	if e != nil || len(ids) != 2 {
		t.Fatal(e)
	}
	if _, e = s.QueueScans(ctx, key, []ScanRequest{next}, 0, until); e == nil {
		t.Fatal("duplicate")
	}
	if list, e := other.Scans(ctx, key, "", false); e != nil || len(list) > 0 {
		t.Fatal("cross-tenant read", e)
	}
	if list, e := s.Scans(ctx, strings.Repeat("b", 64), ids[1], true); e != nil || len(list) > 0 {
		t.Fatal("foreign cancellation", e)
	}
	if list, e := s.Scans(ctx, key, ids[1], true); e != nil || len(list) != 1 || list[0].State != "cancelled" {
		t.Fatal("cancel", e)
	}
	q, e := s.ClaimScan(ctx, key)
	if e != nil || q == nil || q.ID != ids[0] {
		t.Fatal("lease", q, e)
	}
	if again, e := s.ClaimScan(ctx, key); again != nil || e != nil {
		t.Fatal("duplicate lease", e)
	}
	progress := map[string]string{"krino": "running"}
	if !s.AdvanceScan(ctx, q, "running", progress, nil, "") {
		t.Fatal("persist progress")
	}
	resumed := database(t, "app_a")
	list, e := resumed.Scans(ctx, key, q.ID, false)
	if e != nil || len(list) != 1 || list[0].Engines["krino"] != "running" {
		t.Fatal("lost progress", e)
	}
	// Simulate a terminated consumer on a disposable database only. Wait for
	// the real lease to expire. Neither old nor cross-tenant tokens may commit.
	time.Sleep(31 * time.Second)
	second, e := resumed.ClaimScan(ctx, key)
	if e != nil || second == nil || second.Token == q.Token || second.ID != q.ID {
		t.Fatal("recovery", e)
	}
	if s.AdvanceScan(ctx, q, "failed", nil, nil, "") || other.AdvanceScan(ctx, second, "failed", nil, nil, "") {
		t.Fatal("stale fence")
	}
	now := time.Now()
	result := imageaudit.Result{Started: now, Finished: now, Expires: until, Request: v, Inventory: key, Runs: []imageaudit.Run{{Engine: "krino", Version: "unit", Status: "partial", Source: key, Feed: key, Observations: []report.Observation{}}}}
	snapshot, e := result.Snapshot(v, now, now)
	if e != nil {
		t.Fatal(e)
	}
	progress["krino"] = "partial"
	if !resumed.AdvanceScan(ctx, second, "submitted", progress, snapshot, SavedRevision(key)) {
		t.Fatal("submission failed")
	}
	if resumed.AdvanceScan(ctx, second, "submitted", progress, snapshot, SavedRevision(key)) {
		t.Fatal("duplicate submit")
	}
	worker, e := database(t, "work_a").Register(ctx, Budget{CPU: 750, Memory: 384})
	if e != nil {
		t.Fatal(e)
	}
	if state, e := worker.Process(ctx); e != nil || state != "partial" {
		t.Fatal("process", state, e)
	}
	if e = worker.Drain(ctx); e != nil {
		t.Fatal(e)
	}
	list, e = resumed.Scans(ctx, key, q.ID, false)
	if e != nil || len(list) != 1 || list[0].Attempts != 2 || list[0].Job == "" {
		t.Fatal("status", e)
	}
	links, e := s.ImageLinks(ctx)
	if e != nil {
		t.Fatal(e)
	}
	rows := links[list[0].Job]
	if len(rows) != 1 || rows[0].Profile != "" || !rows[0].Current || rows[0].Image != img || rows[0].Repository != link.Repository {
		t.Fatal("automatic link", rows)
	}
	if n, e := s.PendingScans(ctx); e != nil || n != 0 {
		t.Fatal("lost reservation", n, e)
	}

	delayed, err := s.QueueScans(ctx, key, []ScanRequest{req}, 90, until)
	if err != nil || len(delayed) != 1 {
		t.Fatal("schedule", err)
	}
	if claim, err := s.ClaimScan(ctx, key); err != nil || claim != nil {
		t.Fatal("early start", err)
	}
	if _, err = s.Scans(ctx, key, delayed[0], true); err != nil {
		t.Fatal(err)
	}
	if _, err = s.QueueScans(ctx, key, []ScanRequest{req}, 600, until); err == nil {
		t.Fatal("past approval")
	}
	// Force the first transport loss, then fence off the second attempt.
	ids, err = s.QueueScans(ctx, key, []ScanRequest{next}, 0, until)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.ClaimScan(ctx, key)
	if err != nil || claim == nil || !s.AdvanceScan(ctx, claim, "retry", nil, nil, "") {
		t.Fatal("transport loss", err)
	}
	if early, err := s.ClaimScan(ctx, key); err != nil || early != nil {
		t.Fatal("backoff", err)
	}
	time.Sleep(5200 * time.Millisecond)
	claim, err = resumed.ClaimScan(ctx, key)
	if err != nil || claim == nil || claim.ID != ids[0] || !s.AdvanceScan(ctx, claim, "retry", nil, nil, "") {
		t.Fatal("second attempt", err)
	}
	if list, err := s.Scans(ctx, key, ids[0], false); err != nil || len(list) != 1 || list[0].Attempts != 2 || list[0].State != "failed" {
		t.Fatal("retry limit", err)
	}
	t.Log("Schema 10 staged queue, owner and tenant checks, expiry, cancellation, fenced recovery, bounded retry, unsigned links passed")
}

func TestOriginBoundToCapture(t *testing.T) {
	origin := registry.Origin{Registry: "testing", Authority: "registry.example", Repository: "labs/data"}
	img := imageaudit.Image{Origin: origin, Digest: "sha256:" + strings.Repeat("f", 64), Application: "lab", Platform: "linux/amd64"}
	q := ScanRequest{Selection: imageaudit.Selection{Image: img}}
	if q.AuthorizedSource() {
		t.Fatal("missing scope")
	}
	link := ScanLink{Registry: origin.Registry, Authority: origin.Authority, Repository: origin.Repository, Image: registry.Image{Digest: img.Digest, Platform: img.Platform}}
	q.Links = []ScanLink{link, link}
	if !q.AuthorizedSource() {
		t.Fatal("valid scope")
	}
	q.Selection.Image.Origin.Index = "sha256:" + strings.Repeat("b", 64)
	if q.AuthorizedSource() {
		t.Fatal("parent missing")
	}
	link.Image.Index = q.Selection.Image.Origin.Index
	q.Links = []ScanLink{link, link}
	if !q.AuthorizedSource() {
		t.Fatal("matching parent")
	}
	for _, edit := range []func(*ScanLink){
		func(l *ScanLink) { l.Image.Index = img.Digest },
		func(l *ScanLink) { l.Registry = "other" }, func(l *ScanLink) { l.Authority = "other.example" }, func(l *ScanLink) { l.Repository = "other" },
		func(l *ScanLink) { l.Image.Platform = "linux/arm64" }, func(l *ScanLink) { l.Image.Digest = "sha256:" + strings.Repeat("a", 64) },
	} {
		q.Links[1] = link
		edit(&q.Links[1])
		if q.AuthorizedSource() {
			t.Error("substituted scope")
		}
	}
}
