package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/control"
)

func poamInputs() (string, string, time.Time) {
	const controls = `"posture":{"controls":[
 {"framework":"CIS","id":"one","method":"manual","result":"fail","evidence_sha256":"HASH"},
 {"framework":"DISA STIG","id":"two","method":"exception","until":"2026-12-13","evidence_sha256":"HASH"},
 {"framework":"CIS","id":"pass","method":"automated","result":"pass","evidence_sha256":"HASH"}]}`
	base := strings.Replace(baseInventory, `"id":"a"`, `"id":"`+subjectID+`",`+strings.ReplaceAll(controls, "HASH", strings.Repeat("b", 64)), 1)
	plan := fmt.Sprintf(`{"schema":"krino.poam/v1","asset":"%s","system_id":"payment","snapshot_sha256":"%x","actions":[
 {"framework":"CIS","uuid":"550e8400-e29b-41d4-a716-446655440002","control":"one","owner":"ops","action":"Update records.","due":"2026-12-13T12:00:00Z"},
 {"framework":"DISA STIG","uuid":"550e8400-e29b-41d4-a716-446655440003","control":"two","owner":"review","action":"Review expired exception.","due":"2027-01-01T12:00:00Z"}]}`, subjectID, sha256.Sum256([]byte(base)))
	return base, plan, time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
}

func TestExportPOAM(t *testing.T) {
	base, plan, now := poamInputs()
	data, err := ExportPOAM(strings.NewReader(base), strings.NewReader(plan), now)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := control.ParseOSCAL(data, "poam", subjectID)
	if err != nil || len(claims) != 2 || claims[0].Result != "recorded" {
		t.Fatal("round trip", err)
	}
	var root struct {
		Draft struct {
			Risks []struct {
				ID       string    `json:"uuid"`
				Deadline time.Time `json:"deadline"`
				Status   string    `json:"status"`
			} `json:"risks"`
			Items []struct {
				Risks []struct {
					ID string `json:"risk-uuid"`
				} `json:"related-risks"`
			} `json:"poam-items"`
		} `json:"plan-of-action-and-milestones"`
	}
	if err = json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	draft := root.Draft
	if len(draft.Risks) != 2 || len(draft.Items) != 2 || !draft.Risks[0].Deadline.Before(now) {
		t.Fatal("lost overdue risk")
	}
	for i, r := range draft.Risks {
		if r.ID == "" || r.Status != "open" || len(draft.Items[i].Risks) != 1 || draft.Items[i].Risks[0].ID != r.ID {
			t.Fatal("unlinked risk")
		}
	}
	for _, value := range []string{strings.Repeat("b", 64), fmt.Sprintf("%x", sha256.Sum256([]byte(base))), "ops", "review", "recommendation", "2026-12-13"} {
		if !bytes.Contains(data, []byte(value)) {
			t.Fatal("missing provenance", value)
		}
	}
}

func TestPOAMRejectsAmbiguity(t *testing.T) {
	base, plan, now := poamInputs()
	reject := func(src, actions string, at time.Time) {
		t.Helper()
		if b, err := ExportPOAM(strings.NewReader(src), strings.NewReader(actions), at); err == nil || b != nil {
			t.Fatal("invalid draft published")
		}
	}
	reject(base+" ", plan, now)
	reject(base, plan, now.Add(-time.Second))
	reject(base, plan, now.Add(-48*time.Hour))
	reject(base, plan[:strings.LastIndex(plan, ",\n")]+"]}", now)
	reject(base, strings.Repeat(" ", 256<<10)+plan, now)
	for _, pair := range [][2]string{
		{"440003", "440002"}, {"440003", "440001"}, {"440001", "440006"}, {"one", "pass"},
		{"ops", ""}, {"ops", "<script>"}, {"Update records.", "[link](https://example.org)"},
		{"2026-12-13T12", "2026-12-12T12"}, {`"actions"`, `"actions":[],"actions"`},
		{`"owner":"review"`, `"approved":true,"owner":"review"`},
	} {
		reject(base, strings.Replace(plan, pair[0], pair[1], 1), now)
	}
}

func FuzzPOAM(f *testing.F) {
	base, plan, now := poamInputs()
	f.Add([]byte("{}"))
	f.Add([]byte(`{"actions":null}`))
	f.Add([]byte(plan))
	f.Fuzz(func(t *testing.T, actions []byte) {
		raw, err := ExportPOAM(strings.NewReader(base), bytes.NewReader(actions), now)
		if err != nil {
			if raw != nil {
				t.Fatal("partial output")
			}
			return
		}
		if claims, e := control.ParseOSCAL(raw, "poam", subjectID); e != nil || len(claims) != 2 {
			t.Fatal("invalid export")
		}
	})
}
