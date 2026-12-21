package platform

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
)

func verifyScanCapacity(t *testing.T, s *Store) {
	ctx := t.Context()
	other := database(t, "app_b")
	resumed := database(t, "app_a")
	defaults := ScanLimits{"blue", 0, ScanResources{1, 4, 1, 1, 1, 1}}
	capacity := func(s *Store) ScanCapacity {
		t.Helper()
		v, err := s.ScanCapacity(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if capacity(s) != (ScanCapacity{Limits: defaults}) {
		t.Fatal("unsafe default")
	}
	for _, user := range []string{"read_a", "work_a"} {
		db := database(t, user)
		if _, err := db.ScanCapacity(ctx); err == nil {
			t.Error("unauthorized read", user)
		}
		if _, err := db.SetScanLimits(ctx, defaults); err == nil {
			t.Error("unauthorized edit", user)
		}
	}
	if _, err := other.SetScanLimits(ctx, defaults); err == nil {
		t.Fatal("foreign configuration")
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM krino.scan_limits"); err == nil {
		t.Fatal("direct table access")
	}
	if _, err := s.db.ExecContext(ctx, "SELECT krino.claim_scan()"); err == nil {
		t.Fatal("legacy claim")
	}
	for _, r := range []ScanResources{{9, 4, 1, 1, 1, 1}, {2, 9, 1, 1, 1, 1}, {2, 3, 1, 1, 1, 1}, {2, 5, 0, 1, 1, 1}, {2, 4, 1, 3, 1, 1}} {
		if _, err := s.SetScanLimits(ctx, ScanLimits{"blue", 0, r}); err == nil {
			t.Fatal("invalid limit", r)
		}
	}
	key := strings.Repeat("d", 64)
	pin := strings.Repeat("e", 64)
	enqueue := func(digit, mode string, engines ...string) string {
		t.Helper()
		image := imageaudit.Image{Application: "Tool", Digest: "sha256:" + strings.Repeat(digit, 64), Platform: "linux/amd64"}
		req := ScanRequest{Selection: imageaudit.Selection{Image: image, Mode: mode, Policy: pin, Engines: engines}}
		ids, err := s.QueueScans(ctx, key, []ScanRequest{req}, 0, time.Now().Add(4*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return ids[0]
	}
	first := enqueue("1", "adaptive", "krino", "trivy", "grype")
	second := enqueue("2", "concurrent", "krino")
	third := enqueue("3", "concurrent", "trivy", "grype")
	fourth := enqueue("4", "sequential", "trivy", "grype", "clair")
	if q, err := s.ClaimScan(ctx, key); err != nil || q != nil {
		t.Fatal("policy mismatch", err)
	}
	if q, err := other.ClaimScan(ctx, pin); err != nil || q != nil {
		t.Fatal("foreign claim", err)
	}
	limits := ScanLimits{"blue", 0, ScanResources{3, 4, 1, 2, 3, 3}}
	saved, err := s.SetScanLimits(ctx, limits)
	if err != nil || saved.Limits.Revision != 1 || saved.Limits.ScanResources != limits.ScanResources || capacity(resumed) != saved {
		t.Fatal("durable update", saved, err)
	}
	if _, err := resumed.SetScanLimits(ctx, limits); err == nil {
		t.Fatal("stale edit")
	}
	if capacity(other).Limits.Workers != 1 {
		t.Fatal("foreign capacity changed")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, "SELECT krino.claim_scan($1)", pin)
	tx.Rollback()
	if err == nil {
		t.Fatal("stale snapshot")
	}
	// Fresh connections contend for the same ready set. Skip a saturated
	// engine and a two-slot request, leaving both attempts unconsumed.
	type result struct {
		q   *ScanClaim
		err error
	}
	ch := make(chan result, 4)
	for _, db := range []*Store{s, resumed, s, resumed} {
		go func() { q, err := db.ClaimScan(ctx, pin); ch <- result{q, err} }()
	}
	active := map[string]*ScanClaim{}
	for range 4 {
		r := <-ch
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.q != nil {
			if active[r.q.ID] != nil {
				t.Fatal("duplicate")
			}
			active[r.q.ID] = r.q
		}
	}
	if len(active) != 2 || active[first] == nil || active[fourth] == nil || capacity(s).Reserved != (ScanResources{2, 4, 1, 2, 2, 1}) {
		t.Fatal("reservation mismatch", active, capacity(s))
	}
	if _, err := s.SetScanLimits(ctx, saved.Limits); err == nil {
		t.Fatal("edited while active")
	}
	if rows, err := s.Scans(ctx, key, first, true); err != nil || len(rows) != 1 || s.AdvanceScan(ctx, active[first], "running", nil, nil, "") {
		t.Fatal("cancelled lease", err)
	}
	for _, id := range []string{second, third} {
		q, err := resumed.ClaimScan(ctx, pin)
		if err != nil || q == nil || q.ID != id {
			t.Fatal("waiting job", q, err)
		}
		rows, err := s.Scans(ctx, key, id, false)
		if err != nil || len(rows) != 1 || rows[0].Attempts != 1 {
			t.Fatal("attempt consumed", err)
		}
		active[id] = q
	}
	for _, id := range []string{second, third, fourth} {
		if !s.AdvanceScan(ctx, active[id], "failed", nil, nil, "") {
			t.Fatal("release")
		}
	}
	defaults.Revision = 1
	if v, err := s.SetScanLimits(ctx, defaults); err != nil || v.Reserved != (ScanResources{}) {
		t.Fatal("reset", err)
	}
	enqueue("5", "sequential", "clair")
	last := enqueue("6", "sequential", "grype")
	q, err := s.ClaimScan(ctx, pin)
	if err != nil || q == nil {
		t.Fatal(err)
	}
	if next, err := resumed.ClaimScan(ctx, pin); err != nil || next != nil {
		t.Fatal("single worker default", err)
	}
	if !s.AdvanceScan(ctx, q, "failed", nil, nil, "") {
		t.Fatal("release")
	}
	if rows, err := s.Scans(ctx, key, last, true); err != nil || len(rows) != 1 {
		t.Fatal("cancel", err)
	}

	// Every nonempty subset in each mode retains the full engine set.
	for _, mode := range []string{"sequential", "adaptive", "concurrent"} {
		for mask := 1; mask < 16; mask++ {
			want := ScanResources{Workers: 1}
			charges := []*int{&want.Krino, &want.Trivy, &want.Grype, &want.Clair}
			var names []string
			for i, name := range []string{"krino", "trivy", "grype", "clair"} {
				if mask&(1<<i) != 0 {
					names = append(names, name)
					*charges[i] = 1
				}
			}
			want.Slots = len(names)
			if mode == "sequential" {
				want.Slots = 1
			}
			id := enqueue("7", mode, names...)
			claim, err := resumed.ClaimScan(ctx, pin)
			if err != nil || claim == nil || claim.ID != id || !slices.Equal(claim.Request.Selection.Engines, names) || claim.Request.Selection.Mode != mode || capacity(s).Reserved != want {
				t.Fatal(mode, names, claim, err)
			}
			if !resumed.AdvanceScan(ctx, claim, "failed", nil, nil, "") {
				t.Fatal("release")
			}
		}
	}
	t.Log("Schema 14 tenant capacity, concurrent admission, policy routing, cancellation and all 45 engine/mode reservations passed")
}
