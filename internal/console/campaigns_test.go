package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

type campaignLedger struct {
	tenant string
	raw    []byte
	digest string
	events [][]byte
}

func (l campaignLedger) Source() (string, string, []byte, string) {
	return l.tenant, "snapshot", l.raw, l.digest
}
func (l campaignLedger) Since(ctx context.Context, _ int) ([][]byte, error) {
	return l.events, ctx.Err()
}
func (l campaignLedger) Append(context.Context, int, []byte) (bool, error) {
	panic("projection must be read-only")
}

func TestCampaignReplay(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/coordination.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := report.ReadPortfolio(bytes.NewReader(raw), false, "")
	if err != nil {
		t.Fatal(err)
	}
	now := p.Captured.Add(72 * time.Hour)
	l := campaignLedger{tenant: "local", raw: raw, digest: p.Digest}
	var desk LocalCampaigns
	add := func(ctx context.Context) error { return desk.Add(ctx, l, "job", "Imported evidence", now) }
	l.tenant = "other"
	if add(t.Context()) == nil {
		t.Fatal("foreign ledger")
	}
	l.tenant = "local"
	l.digest = strings.Repeat("0", 64)
	if add(t.Context()) == nil {
		t.Fatal("substituted source")
	}
	l.digest = p.Digest
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if add(ctx) == nil {
		t.Fatal("cancelled replay succeeded")
	}
	l.events = [][]byte{[]byte(`{"action":"close"}`)}
	if add(t.Context()) == nil {
		t.Fatal("accepted forged closure")
	}
	l.events = nil
	for i, action := range []string{"assign", "exception", "grant"} {
		at := p.Captured.Add(time.Duration(i) * time.Minute)
		e := Event{Index: 0, At: at, Action: action, Subject: subject(p.Findings[0]), Key: strings.Repeat("a", 64), Actor: "local-analyst", Reason: "private reason"}
		if action == "assign" {
			e.Owner = e.Actor
			e.Due = at.Format(time.DateOnly)
		} else {
			e.Until = at.Add(24 * time.Hour).Format(time.DateOnly)
		}
		if action == "grant" {
			e.Actor = "local-approver"
			e.Key = strings.Repeat("b", 64)
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		l.events = append(l.events, b)
	}
	if err := add(t.Context()); err != nil {
		t.Fatal(err)
	}
	rows := desk.Rows()
	if len(rows) != 3 {
		t.Fatal("unexpected case count", len(rows))
	}
	for _, r := range rows {
		if r.Index == 0 && (r.Assignment == nil || r.Assignment.Digest != p.Digest || r.Assignment.Subject != subject(p.Findings[0]) || r.Assignment.Revision != 3) {
			t.Fatal("missing ledger binding")
		}
		if r.Index == 0 && (!r.Overdue || r.State != "expired" || r.Owner != "local-analyst") {
			t.Fatalf("bad expiry %+v", r)
		}
	}
	b, err := json.Marshal(rows)
	if err != nil || bytes.Contains(b, []byte("private reason")) || bytes.Contains(b, []byte(strings.Repeat("a", 64))) {
		t.Fatal("private review data exposed")
	}
	desk.rows = make([]CampaignRow, maxCampaignRows-1)
	if !errors.Is(add(t.Context()), ErrCampaignLimit) {
		t.Fatal("unbounded task view")
	}
}

func TestCampaignRecurrence(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	makeCase := func() *workspace {
		f := report.Instance{Identity: report.Identity{Asset: "asset", App: "app", Installed: "1", Advisory: "demo", Component: "pkg", Kind: "host"},
			Package:  &report.PackageScope{Ecosystem: "deb", Distribution: "debian", Stream: "12", Platform: "linux/amd64"},
			Proposal: "upgrade", Overlap: report.Overlap{Expected: 1, Complete: 1}, Evidence: []report.Evidence{{Status: "complete", Disposition: "affected"}}}
		return &workspace{portfolio: &report.Portfolio{Digest: "new", Captured: now, Findings: []report.Instance{f},
			Coverage:  []report.RunCoverage{{Asset: f.Asset, Engine: "inventory"}},
			Campaigns: []report.Campaign{{Action: f.Proposal, Findings: []int{0}}}}}
	}
	for name, change := range map[string]func(*report.Portfolio){
		"recurs":      func(*report.Portfolio) {},
		"unknown":     func(p *report.Portfolio) { p.Findings[0].Package = nil },
		"stream":      func(p *report.Portfolio) { p.Findings[0].Package.Stream = "13" },
		"app":         func(p *report.Portfolio) { p.Findings[0].App = "other" },
		"partial":     func(p *report.Portfolio) { p.Findings[0].Overlap.Complete = 0 },
		"negative":    func(p *report.Portfolio) { p.Findings[0].Evidence[0].Disposition = "fixed" },
		"unspecified": func(p *report.Portfolio) { p.Findings[0].Evidence[0].Disposition = "" },
		"disputed":    func(p *report.Portfolio) { p.Findings[0].Overlap.Disagreements = []string{"affectedness"} },
		"engine":      func(p *report.Portfolio) { p.Coverage[0].Engine = "other" },
		"before":      func(p *report.Portfolio) { p.Captured = now.Add(-time.Hour) },
		"future":      func(p *report.Portfolio) { p.Captured = now.Add(time.Minute) },
		"replay":      func(p *report.Portfolio) { p.Digest = "old" },
		"action":      func(p *report.Portfolio) { p.Campaigns[0].Action = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			prev, next := makeCase(), makeCase()
			prev.portfolio.Digest = "old"
			prev.portfolio.Captured = now.Add(-2 * time.Hour)
			prev.last = map[int]Event{0: {Action: "close", At: now.Add(-time.Hour)}}
			prev.assignments = map[int]Event{0: {fields: fields{Owner: "old", Due: "2026-12-13"}}}
			change(next.portfolio)
			var d LocalCampaigns
			for job, ws := range map[string]*workspace{"old": prev, "new": next} {
				if err := d.collect(ws, job, "Imported evidence", now); err != nil {
					t.Fatal(err)
				}
			}
			rows := d.Rows()
			r := rows[0]
			want := name == "recurs"
			if r.Job != "new" || r.Recurrence != want || (r.State == "reopen") != want || (r.PriorClosure != nil) != want || r.Owner != "" || r.Due != "" || rows[1].State != "close" || rows[1].Overdue {
				t.Fatalf("bad linkage %+v", rows)
			}
		})
	}
}

func TestCampaignDeadlineReplay(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/coordination.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := report.ReadPortfolio(bytes.NewReader(raw), false, "")
	if err != nil {
		t.Fatal(err)
	}
	l := campaignLedger{tenant: "local", raw: raw, digest: p.Digest}
	day := time.Date(2028, 2, 27, 15, 0, 0, 0, time.UTC)
	midnight := time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)
	record := func(at time.Time, action string, extra fields) {
		t.Helper()
		e := Event{Index: 0, At: at, Action: action, Subject: subject(p.Findings[0]), Key: strings.Repeat("a", 64), Actor: "local-analyst", Reason: "sensitive", fields: extra}
		if roleFor(e) == "approver" {
			e.Actor = "local-approver"
			e.Key = strings.Repeat("b", 64)
		}
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		l.events = append(l.events, data)
	}
	read := func(at time.Time) CampaignRow {
		t.Helper()
		var d LocalCampaigns
		if err := d.Add(t.Context(), l, "job", "Saved observation", at); err != nil {
			t.Fatal(err)
		}
		var row CampaignRow
		for _, r := range d.Rows() {
			if r.Index == 0 {
				row = r
			} else if r.Deadline != nil {
				t.Fatal("cross-task deadline")
			}
		}
		return row
	}
	assign := func(due string) { record(day, "assign", fields{Owner: "local-analyst", Due: due}) }
	closeTask := func(at time.Time) {
		record(at, "request", fields{})
		record(at, "approve", fields{})
		change := fields{Evidence: strings.Repeat("c", 64)}
		record(at, "evidence", change)
		record(at, "close", change)
	}
	assign("2028-02-28")
	assign("2028-02-28")
	record(day, "exception", fields{Until: "2028-03-12"})
	record(day, "reopen", fields{})
	assign("2028-03-12")
	assign("2028-02-29")
	end := midnight.Add(-time.Nanosecond).In(time.FixedZone("offset", 3600))
	closeTask(end)
	r := read(midnight)
	h := r.Deadline
	if r.State != "close" || r.Due != "2028-02-29" || r.Overdue || h == nil || h.Changes != 2 || h.Extensions != 1 || h.Reopens != 0 || len(h.Points) != 4 || h.Omitted != 0 {
		t.Fatalf("bad closure projection %+v", h)
	}
	for i, want := range []string{"assigned", "extended", "shortened", "closed"} {
		if h.Points[i].Change != want {
			t.Fatal("wrong order", i)
		}
	}
	last := h.Points[3]
	if last.Original != "late" || last.Outcome != "on_time" || !last.At.Equal(end) || last.At.Location() != time.UTC {
		t.Fatal(last)
	}
	data, err := json.Marshal(h)
	if err != nil || bytes.Contains(data, []byte("sensitive")) || bytes.Contains(data, []byte("local-")) || bytes.Contains(data, []byte(strings.Repeat("c", 64))) || bytes.Contains(data, []byte("key")) {
		t.Fatal("private event fields projected")
	}
	record(midnight, "reopen", fields{})
	r = read(midnight)
	if r.State != "reopen" || !r.Overdue || r.Deadline.Reopens != 1 || r.Deadline.Points[4].Change != "reopened" {
		t.Fatal("reopened state lost")
	}
	closeTask(midnight)
	if r := read(end); r.Deadline != nil {
		t.Fatal("returned history from after as_of")
	}
	r = read(midnight)
	if h := r.Deadline; h.Points[len(h.Points)-1].Outcome != "late" || h.Reopens != 1 {
		t.Fatal("reclosure at UTC boundary misclassified")
	}
	record(midnight, "reopen", fields{})
	record(midnight, "assign", fields{Owner: "local-analyst", Due: "2028-03-03"})
	r = read(midnight)
	h = r.Deadline
	if r.Overdue || h.LateExtensions != 1 || h.Extensions != 2 || h.Reopens != 2 || !h.Points[len(h.Points)-1].LateExtension {
		t.Fatal("post-deadline extension lost")
	}
}

func TestCampaignDeadlineLimit(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var events []Event
	for i := range maxEvents {
		events = append(events, Event{Action: "assign", At: now, fields: fields{Due: now.AddDate(0, 0, i).Format(time.DateOnly)}})
	}
	h := deadlineHistories(events, now)[0]
	if h == nil || len(h.Points) != maxDeadlinePoints || h.Changes != maxEvents-1 || h.Changes != h.Extensions || h.Omitted != maxEvents-maxDeadlinePoints {
		t.Fatal("deadline window inconsistent")
	}
	for i, p := range h.Points {
		if i > 0 {
			i += h.Omitted
		}
		if p.Due != events[i].Due {
			t.Fatal("lost original or latest deadline")
		}
	}
}
