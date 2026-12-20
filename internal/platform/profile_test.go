package platform

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/registry"
)

func trialProfile(mode string) Profile {
	p := Profile{ID: mode, Scanners: []string{"krino", "trivy", "grype", "clair"}, Mode: mode, CPU: 500, Memory: 256, Slots: 3, Timeout: 60, EngineSeconds: 10, Scope: "organization", Target: "demo"}
	if mode == "sequential" {
		p.Slots = 1
	}
	return p
}

func TestProfileAdmission(t *testing.T) {
	for _, mode := range []string{"sequential", "concurrent", "adaptive"} {
		p := trialProfile(mode)
		var busy, peak atomic.Int32
		err := p.dispatch(t.Context(), 1024, p.Scanners, func(_ int) error {
			n := busy.Add(1)
			defer busy.Add(-1)
			for old := peak.Load(); old < n && !peak.CompareAndSwap(old, n); old = peak.Load() {
			}
			time.Sleep(40 * time.Millisecond)
			return nil
		})
		if err != nil || peak.Load() > int32(p.Slots) || mode != "concurrent" && peak.Load() != 1 || mode == "concurrent" && peak.Load() < 2 {
			t.Fatal(mode, err, peak.Load())
		}
		t.Log(mode, "peak concurrent parser tasks", peak.Load())
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if p.dispatch(ctx, 1024, p.Scanners, func(_ int) error { return nil }) == nil {
			t.Fatal("cancel ignored")
		}
		p.Memory = 10000
		if p.valid() {
			t.Fatal("resource cap ignored")
		}
	}
}
func verifyProfiles(t *testing.T, a *Store) {
	ctx := t.Context()
	other := database(t, "app_b")
	reader := database(t, "read_a")
	worker, e := database(t, "work_a").Register(ctx, Budget{CPU: 750, Memory: 384})
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile("../../testdata/results.json")
	if e != nil {
		t.Fatal(e)
	}
	var d struct {
		Assets []struct {
			ID string `json:"id"`
		} `json:"assets"`
	}
	if json.Unmarshal(data, &d) != nil {
		t.Fatal("sample")
	}
	for _, mode := range []string{"sequential", "concurrent", "adaptive"} {
		p := trialProfile(mode)
		p.Digests = []string{d.Assets[0].ID, d.Assets[1].ID}
		if e = a.SaveProfile(ctx, p); e != nil {
			t.Fatal(e)
		}
		if reader.SaveProfile(ctx, p) == nil || a.SaveProfile(ctx, p) == nil {
			t.Fatal("unauthorized mutation")
		}
		req, err := p.Bind(data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = other.Submit(ctx, req); err == nil {
			t.Fatal("foreign profile")
		}
		id, err := a.Submit(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := a.Submit(ctx, req); err != nil || again.Job != id.Job {
			t.Fatal("duplicate queued", err)
		}
		if state, err := worker.Process(ctx); err != nil || state != "partial" {
			t.Fatal(mode, state, err)
		}
		if _, p, err := reader.Evidence(ctx, id.Job); err != nil || p.Totals.Gaps != 3 {
			t.Fatal("review", err)
		}
	}
	update := func(at time.Time) []byte {
		return bytes.Replace(data, []byte("2026-12-12T09:00:00Z"), []byte(at.UTC().Format(time.RFC3339)), 1)
	}
	fresh := update(time.Now().Add(-time.Minute))
	if _, err := other.PollProfile(ctx, "sequential", 60, fresh); err == nil {
		t.Fatal("foreign schedule")
	}
	if state, err := a.PollProfile(ctx, "sequential", 60, update(time.Now().Add(-48*time.Hour))); err != nil || state != "outdated" {
		t.Fatal(state, err)
	}
	if job, err := a.PollProfile(ctx, "sequential", 60, fresh); err != nil || len(job) != 36 {
		t.Fatal(job, err)
	}
	if state, err := database(t, "app_a").PollProfile(ctx, "sequential", 60, fresh); err != nil || state != "not_due" {
		t.Fatal(state, err)
	}
	if state, err := worker.Process(ctx); err != nil || state != "partial" {
		t.Fatal("scheduled", state, err)
	}
	if e = worker.Drain(ctx); e != nil {
		t.Fatal(e)
	}
	if p, e := database(t, "app_a").Profiles(ctx); e != nil || len(p) != 3 {
		t.Fatal("profile persistence", e)
	}
	if p, e := other.Profiles(ctx); e != nil || len(p) != 0 {
		t.Fatal("foreign profiles", e)
	}
	for _, id := range []string{"east", "west"} {
		c := registry.Connection{ID: id, Tenant: "blue", Host: "registry.example", Catalog: true, Repositories: []string{"team"}, Rate: 2, Page: 10, Interval: 3600, Credential: t.TempDir() + "/absent"}
		if state, err := a.PollRegistry(ctx, c); err != nil || state != "configuration_error" {
			t.Fatal(state, err)
		}
		if state, err := a.PollRegistry(ctx, c); err != nil || state != "not_due_or_busy" {
			t.Fatal(state, err)
		}
		if _, err := other.PollRegistry(ctx, c); err == nil {
			t.Fatal("cross tenant")
		}
	}
	if b, e := other.List(ctx, "registries", "", 0); e != nil || strings.TrimSpace(string(b)) != "[]" {
		t.Fatal("foreign registry metadata", e)
	}
	if b, e := a.List(ctx, "registries", "", 0); e != nil || !bytes.Contains(b, []byte("west")) || !bytes.Contains(b, []byte("east")) || bytes.Contains(b, []byte("absent")) {
		t.Fatal("registry history", e)
	}
	if b, err := a.List(ctx, "registry-pair", "east", 0); err != nil || !bytes.Contains(b, []byte("east")) || bytes.Contains(b, []byte("west")) {
		t.Fatal("missing pinned registry history", err)
	}
	if b, err := other.List(ctx, "registry-pair", "east", 0); err != nil || strings.TrimSpace(string(b)) != "[]" {
		t.Fatal("foreign pair", err)
	}
	t.Log("PostgreSQL import profiles, duplicate prevention, poll scheduling and tenant isolation passed")
}

func TestProfileSelections(t *testing.T) {
	for mask := 0; mask < 16; mask++ {
		p := trialProfile("sequential")
		engines := p.Scanners
		p.Scanners = nil
		for i, name := range engines {
			if mask&(1<<i) != 0 {
				p.Scanners = append(p.Scanners, name)
			}
		}
		job, err := p.Bind([]byte("sample"))
		if mask == 0 {
			if err == nil {
				t.Fatal("empty profile accepted")
			}
			continue
		}
		saved, data, e := splitProfile(job.Source)
		if err != nil || e != nil || !slices.Equal(saved.Scanners, p.Scanners) || string(data) != "sample" {
			t.Fatal(mask, err, e)
		}
	}
}

func verifyLinks(t *testing.T, s *Store) {
	ctx := t.Context()
	other := database(t, "app_b")
	reader := database(t, "read_a")
	raw, err := os.ReadFile("../../testdata/results.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Schema   string           `json:"schema"`
		Captured string           `json:"captured_at"`
		Assets   []map[string]any `json:"assets"`
	}
	if err = json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	d.Assets = d.Assets[:1]
	raw, err = json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	digest := d.Assets[0]["id"].(string)
	p := trialProfile("sequential")
	p.ID = "links"
	p.Scope = "repository"
	p.Target = "controlled/team/api"
	p.Digests = []string{digest}
	if err = s.SaveProfile(ctx, p); err != nil {
		t.Fatal(err)
	}
	req, err := p.Bind(raw)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := s.Submit(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][4]int{{500, 256, 61, 0}, {500, 257, 60, 0}, {499, 256, 60, 0}, {500, 256, 60, 1}} {
		rev := SavedRevision(req.Feed)
		if tc[3] != 0 {
			rev = strings.Repeat("a", 64)
		}
		for _, q := range []string{"SELECT * FROM krino.submit_profile($1,$2,$3,$4,$5)", "SELECT * FROM krino.submit($1,'profiled',$2,$3,$4,0,$5,3,0)"} {
			if _, e := s.db.ExecContext(ctx, q, req.Source, rev, tc[0], tc[1], tc[2]); e == nil {
				t.Fatal("budget or revision bypass", tc)
			}
		}
	}
	worker, e := database(t, "work_a").Register(ctx, Budget{CPU: 750, Memory: 384})
	if e != nil {
		t.Fatal(e)
	}
	if state, e := worker.Process(ctx); e != nil || state != "complete" {
		t.Fatal(state, e)
	}
	if err = worker.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	_, report, err := s.Evidence(ctx, receipt.Job)
	if err != nil {
		t.Fatal(err)
	}
	img := registry.Image{Platform: "linux/amd64", Tag: "latest", Digest: digest}
	c := registry.Discovery{ID: "controlled", Host: "example.invalid", State: "connected"}
	for _, repo := range []string{"team/api", "team/other"} {
		c.Repositories = append(c.Repositories, registry.Repository{Name: repo, State: "connected", Images: []registry.Image{img}})
	}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.ExecContext(ctx, "select krino.record_registry('controlled',600,$1)", string(body)); err != nil {
		t.Fatal(err)
	}
	var capture string
	if err = s.db.QueryRowContext(ctx, "SELECT v->>'seq' FROM krino.registry_history('controlled') v").Scan(&capture); err != nil {
		t.Fatal(err)
	}
	l := ImageLink{Version: 1, Registry: c.ID, Authority: c.Host, Capture: capture, Repository: "team/api", Image: img, Profile: p.ID, Job: receipt.Job, Snapshot: report.Digest, Reason: "controlled scope check"}
	for _, change := range []func(*ImageLink){
		func(x *ImageLink) { x.Capture = "0" }, func(x *ImageLink) { x.Image.Platform = "linux/arm64" }, func(x *ImageLink) { x.Repository = "team/other" }, func(x *ImageLink) { x.Authority = "other" }, func(x *ImageLink) { x.Registry = "east" }, func(x *ImageLink) { x.Profile = "other" }, func(x *ImageLink) { x.Image.Index = digest }, func(x *ImageLink) { x.Image.Tag = "wrong" }, func(x *ImageLink) { x.Snapshot = "changed" }, func(x *ImageLink) { x.Image.Digest = "sha256:" + strings.Repeat("d", 64) },
	} {
		bad := l
		change(&bad)
		if _, e = s.MapReport(ctx, bad); e == nil {
			t.Fatal("substitution accepted", bad)
		}
	}
	if _, e = reader.MapReport(ctx, l); e == nil {
		t.Fatal("reader mapped")
	}
	if _, e = other.MapReport(ctx, l); e == nil {
		t.Fatal("foreign link")
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := s.MapReport(ctx, l); results <- err }()
	}
	a, b := <-results, <-results
	if (a == nil) == (b == nil) {
		t.Fatal("expected exactly one mapping", a, b)
	}
	links, e := database(t, "app_a").ImageLinks(ctx)
	if e != nil || len(links[l.Job]) != 1 || !links[l.Job][0].Current || links[l.Job][0].Actor != "app_a" {
		t.Fatal(links, e)
	}
	if links, e = other.ImageLinks(ctx); e != nil || len(links) != 0 {
		t.Fatal("tenant link exposure", e)
	}
	if _, e = reader.ImageLinks(ctx); e == nil {
		t.Fatal("reader link exposure")
	}
	if _, e = s.db.ExecContext(ctx, "UPDATE krino.image_links SET repository='other'"); e == nil {
		t.Fatal("mutable mapping")
	}
	t.Log("Schema 7 upgrade, profiled SQL admission, competing links, substitution rejection and tenant isolation passed")
}
