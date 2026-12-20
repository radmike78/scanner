package console

import (
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func TestExceptionBoundAtRequestAndApproval(t *testing.T) {
	c, _ := fixture(t)
	tn := c.Tenants[0]
	limit := 7
	tn.Exceptions = report.ExceptionPolicy{Maximum: &limit}
	ws, err := loadWorkspace(tn, c.State)
	must(t, err)
	today := time.Now().UTC()
	idx, rev := 0, 0
	dec := decision{fields: fields{Owner: tn.Members[1].ID, Due: today.AddDate(0, 0, 2).Format(time.DateOnly)}, Subject: subject(ws.portfolio.Findings[0]), Digest: ws.portfolio.Digest, Index: &idx, Revision: &rev, Action: "assign", Reason: "review exposure"}
	send := func(who int, ok bool) {
		t.Helper()
		_, err := ws.decide(tn.Members[who], dec)
		if (err == nil) != ok {
			t.Fatal("unexpected decision", dec.Action, err)
		}
		if ok {
			rev++
		}
	}
	send(1, true)
	dec.Action = "exception"
	dec.fields = fields{Until: today.AddDate(0, 0, 10).Format(time.DateOnly)}
	send(1, false)
	dec.Until = today.AddDate(0, 0, 4).Format(time.DateOnly)
	send(1, true)
	tn.Exceptions.Assets = map[string]int{ws.portfolio.Findings[0].Asset: 1}
	ws, err = loadWorkspace(tn, c.State)
	must(t, err)
	if ws.exceptionLimits()[0] != 1 {
		t.Fatal("wrong browser policy")
	}
	dec.Action = "grant"
	send(2, false)
	dec.Action = "decline"
	send(2, true)
	if ws.last[0].Action != "decline" || len(ws.events) != 3 {
		t.Fatal("lost decision history")
	}
}

func TestStrictExceptionLink(t *testing.T) {
	now := time.Now().UTC()
	old := CampaignRow{CampaignTask: CampaignTask{"old", 0}, Identity: report.Identity{Asset: "asset", App: "api", Component: "pkg", Installed: "4"}, Origin: "scan", Scope: &report.PackageScope{Stream: "9"}, State: "grant", engines: "a", digest: "a", Captured: now.Add(-2 * time.Hour), exceptionAt: now.Add(-time.Hour)}
	current := old
	current.Job = "new"
	current.digest = "b"
	current.State = "open"
	current.Captured = now
	current.engines = "b"
	check := func(row CampaignRow, want bool) {
		t.Helper()
		d := LocalCampaigns{rows: []CampaignRow{row, old}}
		r := d.Rows()
		for _, entry := range r {
			if entry.Job == "new" && ((entry.PriorException != nil) != want || (entry.ExceptionReview != "") != want || entry.State != "open" || entry.Until != "") {
				t.Fatal("incorrect exception linkage", entry)
			}
		}
	}
	check(current, true)
	changed := current
	changed.Scope = nil
	check(changed, false)
	changed = current
	changed.Asset = "different"
	check(changed, false)
	changed = current
	changed.digest = "a"
	check(changed, false)
	changed = current
	changed.Captured = old.exceptionAt
	check(changed, false)
	changed = current
	changed.Origin = "other"
	check(changed, false)
}
