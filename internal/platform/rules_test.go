package platform

import (
	"encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
)

func verifyScanRules(t *testing.T, s *Store) {
	ctx := t.Context()
	key := strings.Repeat("c", 64)
	other, reader := database(t, "app_b"), database(t, "read_a")
	image := registry.Image{Tag: "release", Platform: "linux/amd64", Digest: "sha256:" + strings.Repeat("3", 64)}
	// Advance only the disposable catalog's refresh deadline between samples.
	// The migration login's fixture membership is never visible outside the
	// transaction. Runtime roles have no table privileges.
	fixture := database(t, "migration")
	capture := func(digest string) string {
		if _, err := fixture.db.ExecContext(ctx, `INSERT INTO krino.members VALUES(session_user,'blue','manager');
 UPDATE krino.catalogs SET due=clock_timestamp() WHERE id='watched';
 DELETE FROM krino.members WHERE login=session_user`); err != nil {
			t.Fatal(err)
		}
		im := image
		im.Digest = digest
		c := registry.Discovery{ID: "watched", Host: "test.invalid", State: "connected", Repositories: []registry.Repository{{Name: "tool", State: "connected", Images: []registry.Image{im}}}}
		raw, _ := json.Marshal(c)
		if _, e := s.db.ExecContext(ctx, "select krino.record_registry('watched',600,$1)", string(raw)); e != nil {
			t.Fatal(e)
		}
		var seq string
		if e := s.db.QueryRowContext(ctx, "select v->>'seq' from krino.registry_history('watched') v").Scan(&seq); e != nil {
			t.Fatal(e)
		}
		return seq
	}
	im := imageaudit.Image{Digest: image.Digest, Application: "Tool", Platform: image.Platform}
	next := im
	next.Digest = "sha256:" + strings.Repeat("4", 64)
	p := ScanPlan{Count: 1, Successor: &next, Request: ScanRequest{Selection: imageaudit.Selection{Image: im, Mode: "adaptive", Policy: key, Engines: []string{"krino"}}, Links: []ScanLink{{Registry: "watched", Authority: "test.invalid", Repository: "tool", Image: image, Capture: capture(im.Digest)}}}}
	until := time.Now().Add(45 * time.Minute)
	create := func(p ScanPlan) ScanRule {
		id, e := s.AddScanRule(ctx, key, p, until)
		if e != nil {
			t.Fatal(e)
		}
		rules, e := s.ScanRules(ctx, key, "")
		if e != nil || len(rules) == 0 || rules[0].ID != id {
			t.Fatal(rules, e)
		}
		return rules[0]
	}
	if _, e := reader.AddScanRule(ctx, key, p, until); e == nil {
		t.Fatal("reader created rule")
	}
	if _, e := other.AddScanRule(ctx, key, p, until); e == nil {
		t.Fatal("cross tenant capture")
	}
	repeat := p
	repeat.Successor = nil
	repeat.Seconds = 300
	repeat.Count = 2
	scheduled := create(repeat)
	if _, e := s.AddScanRule(ctx, key, p, until); e == nil {
		t.Fatal("duplicate rule")
	}
	if _, e := s.ScanRules(ctx, strings.Repeat("0", 64), scheduled.ID); e == nil {
		t.Fatal("foreign cancel")
	}
	if rules, e := s.ScanRules(ctx, key, scheduled.ID); e != nil || rules[0].State != "stopped" {
		t.Fatal(rules, e)
	}
	rule := create(p)
	if e := s.TickScanRule(ctx, key, rule, false); e != nil {
		t.Fatal(e)
	}
	rule = create(p)
	capture("sha256:" + strings.Repeat("5", 64))
	if e := s.TickScanRule(ctx, key, rule, true); e != nil {
		t.Fatal(e)
	}
	p.Request.Links[0].Capture = capture(im.Digest)
	rule = create(p)
	if e := s.TickScanRule(ctx, key, rule, true); e != nil {
		t.Fatal(e)
	}
	if _, e := s.ScanRules(ctx, key, rule.ID); e != nil {
		t.Fatal(e)
	}
	rule = create(p)
	fresh := capture(next.Digest)
	for range 2 {
		if e := s.TickScanRule(ctx, key, rule, true); e != nil {
			t.Fatal(e)
		}
	}
	rules, e := s.ScanRules(ctx, key, "")
	if e != nil || len(rules) != 5 || rules[0].State != "finished" || rules[2].State != "blocked" || rules[3].State != "blocked" {
		t.Fatal(rules, e)
	}
	q, e := s.ClaimScan(ctx, key)
	if e != nil || q == nil || q.ID != rules[0].LastScan || q.Request.Selection.Image != next || q.Request.Links[0].Capture != fresh {
		t.Fatal(q, e)
	}
	if !s.AdvanceScan(ctx, q, "failed", nil, nil, "") {
		t.Fatal("finish scan")
	}
	if rows, e := s.Scans(ctx, key, "", false); e != nil || len(rows) != 1 {
		t.Fatal(rows, e)
	}
}
