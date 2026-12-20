package main

import (
	"github.com/radmike78/scanner/internal/platform"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/report"
)

func TestBriefingAccessAndSelection(t *testing.T) {
	service := localService{pages: make(chan struct{})}
	for _, role := range []string{"other", "analyst", "approver"} {
		req := httptest.NewRequest("POST", "/local/briefing", nil)
		req.Header.Set("X-Local-Role", role)
		req.Header.Set("X-Local-Key", strings.Repeat("a", 64))
		w := httptest.NewRecorder()
		service.briefing(w, req)
		want := 429
		if role == "other" {
			want = 403
		}
		if w.Code != want {
			t.Fatalf("role %q got %d", role, w.Code)
		}
	}
	id := "11111111-1111-1111-1111-111111111111"
	history := []entry{{ID: id}}
	for _, body := range []string{`{}`, `{"jobs":[]}`, `{"jobs":["` + id + `"],"tasks":0}`, `{"jobs":["` + id + `","` + id + `"]}`, `{"jobs":["` + id + `"],"jobs":["` + id + `"]}`, `{"jobs":["22222222-1111-1111-1111-111111111111"]}`} {
		if _, ok := selection(strings.NewReader(body), history); ok {
			t.Fatal("accepted invalid selection")
		}
	}
	if jobs, ok := selection(strings.NewReader(`{"jobs":["`+id+`"]}`), history); !ok || len(jobs) != 1 || jobs[0].ID != id {
		t.Fatal("valid selection")
	}
}
func TestBriefingPartial(t *testing.T) {
	p := &report.Portfolio{Coverage: []report.RunCoverage{{Engine: "krino", Status: "complete", Feed: "private-input"}, {Engine: "grype", Status: "failed"}}, Overlap: report.OverlapCounts{Disagreements: 1}}
	j := jobBrief{State: "complete"}
	j.observe(p, false)
	j.task(console.CampaignRow{Overdue: true, Held: true})
	if j.Instances != nil || j.Coverage != "incomplete" || j.Disagreements != 1 || len(j.Engines) != 2 || j.Overdue != 1 || j.Held != 1 || j.Engines[0].Basis == "private-input" {
		t.Fatalf("unsafe summary %+v", j)
	}
	p.Coverage = p.Coverage[:1]
	j = jobBrief{State: "complete"}
	j.observe(p, true)
	if j.Instances != nil || j.Coverage != "incomplete" {
		t.Fatal("offline gap cleared")
	}
	j = jobBrief{State: "complete"}
	j.observe(p, false)
	if j.Instances == nil || *j.Instances != 0 || j.Coverage != "reported" {
		t.Fatal("lost reported zero")
	}
}

func TestBriefingSignalsDoNotChangeOriginal(t *testing.T) {
	now := time.Now().UTC()
	id := "CVE-2024-39689"
	zero := 0.0
	p := &report.Portfolio{Captured: now.Add(-time.Hour), Findings: []report.Instance{{Identity: report.Identity{Advisory: id}}}}
	r := &report.Research{Retrieved: now, Expires: now.Add(time.Hour), KEV: &report.SignalRevision{}, EPSS: &report.SignalRevision{}, Records: map[string]report.Record{id: {Listed: true, Score: &zero}}}
	changes := []platform.ResearchTransition{{Retrieved: now, Reassess: []string{id, "CVE-2014-0160"}}}
	var j jobBrief
	s := localService{}
	s.enrich(t.Context(), &j, p, r, changes, now)
	if j.Listed != 1 || j.Matched != 1 || j.Scored != 1 || len(j.Recheck) != 1 || j.Recheck[0] != id || j.InventoryLeads != nil || p.Research != nil {
		t.Fatal(j)
	}
	var expired jobBrief
	s.enrich(t.Context(), &expired, p, r, changes, r.Expires)
	if expired.Matched != 0 || len(expired.Recheck) != 0 {
		t.Fatal("expired signal")
	}
}
