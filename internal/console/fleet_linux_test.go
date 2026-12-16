package console

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
)

func TestFleetReviewProgress(t *testing.T) {
	if os.Getenv("KRINO_FLEET_LAB") != "1" {
		t.Skip("requires disposable fleet instance")
	}
	ctx := t.Context()
	dir := os.Getenv("KRINO_TEST_CONFIG_DIR")
	get := func(name string) []byte {
		b, err := platform.Private(filepath.Join(dir, name), 1<<20)
		must(t, err)
		return b
	}
	var plan platform.FleetPlan
	must(t, json.Unmarshal(get("blue.json"), &plan))
	plan.Targets = plan.Targets[:1]
	reader := reviewDB(t, "read_a")
	key := platform.SoftwareAuthority{Public: get("blue.pub"), Pin: string(get("blue.pin"))}
	p, err := reader.CurrentSoftware(ctx, plan.Targets[0].Root, key)
	must(t, err)
	backend, err := reviewDB(t, "review_a").Reviews(ctx, p.Software.Job)
	must(t, err)
	c, _ := fixture(t)
	scope := c.Tenants[0]
	scope.ID = "blue"
	scope.Results = ""
	scope.backend = backend
	ws, err := loadWorkspaceContext(ctx, scope, "")
	must(t, err)
	analyst, approver := scope.Members[1], scope.Members[2]
	index, rev := 0, 0
	until := time.Now().UTC().Add(48 * time.Hour).Format(time.DateOnly)
	d := decision{Index: &index, Revision: &rev, Action: "assign", Digest: ws.portfolio.Digest, Subject: subject(ws.portfolio.Findings[0]), Reason: "Synthetic delegation", fields: fields{Owner: analyst.ID, Due: until}}
	_, err = ws.decide(analyst, d)
	must(t, err)
	rev++
	d.Action = "exception"
	d.fields = fields{Until: until}
	_, err = ws.decide(analyst, d)
	must(t, err)
	rev++
	d.Action = "grant"
	_, err = ws.decide(approver, d)
	must(t, err)
	result, err := reviewDB(t, "app_a").SoftwareFleet(ctx, plan, key, filepath.Join(dir, "blue"))
	must(t, err)
	if result.Partial != 1 || result.NewAlerts != 0 || result.Overdue != 1 {
		t.Fatal(result)
	}
	task := result.Entries[0].Tasks[0]
	if task.Owner != analyst.ID || task.State != "exception granted" || task.Until != until || !task.Held {
		t.Fatal(task)
	}
	t.Log("Console assignment and independent exception grant reflected without resetting SLA or lifting holds")
}
