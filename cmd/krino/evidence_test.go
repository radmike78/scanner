package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/evidence"
)

// The papers are written for the person who ran the command and nobody
// else, and the history carries a first detection from one run to the next.
func TestEvidenceWritesAPrivatePackAndKeepsItsHistory(t *testing.T) {
	scan, dir := libBundle(t), t.TempDir()
	out, hist := filepath.Join(dir, "pack"), filepath.Join(dir, "history.json")
	first := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	var said bytes.Buffer
	if err := writeEvidence([]string{"--bundle", scan, "--out", out, "--history", hist}, &said, first); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "Krino has sent nothing to anyone") {
		t.Errorf("output:\n%s", said.String())
	}
	for _, name := range []string{"README.md", "fedramp/vulnerability-detail-report.json", "fedramp/accepted-vulnerability-info.json", "fedramp/historical-ver-activity.json",
		"fedramp/monthly-report.md", "fedramp/evaluations-to-fill-in.json", "eu-cra/draft-notices.md", "eu-cra/draft-notices.json", "pci-dss/evidence.md", "pci-dss/evidence.json"} {
		info, err := os.Stat(filepath.Join(out, filepath.FromSlash(name)))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s can be read by others: %v", name, info.Mode().Perm())
		}
	}
	if info, err := os.Stat(hist); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("history: %v %v", err, info)
	}

	// Fill in one evaluation from the sheet, and run again a week later.
	var sheet map[string]map[string]any
	if err := json.Unmarshal([]byte(read(t, filepath.Join(out, "fedramp", "evaluations-to-fill-in.json"))), &sheet); err != nil || len(sheet) == 0 {
		t.Fatalf("sheet: %v", err)
	}
	var id string
	for k := range sheet {
		if id == "" || k < id {
			id = k
		}
	}
	sheet[id]["evaluated_at"], sheet[id]["likely_exploitable"], sheet[id]["internet_reachable"], sheet[id]["rating"] = "2026-12-02T10:00:00Z", false, false, 2
	// The other lines are left as they came, with nothing filled in.
	for k := range sheet {
		if k != id {
			delete(sheet[k], "evaluated_at")
		}
	}
	filled, _ := json.Marshal(sheet)
	evals := filepath.Join(dir, "evaluations.json")
	if err := os.WriteFile(evals, filled, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeEvidence([]string{"--bundle", scan, "--out", out, "--history", hist, "--evaluations", evals, "--fedramp-class", "B", "--fedramp-package-uri", "https://provider.example/fedramp/overview"}, &said, first.AddDate(0, 0, 7)); err != nil {
		t.Fatal(err)
	}
	var report struct {
		URI    string                    `json:"certificationPackageOverviewUri"`
		Period struct{ From, To string } `json:"reportPeriod"`
		Vulns  []map[string]any          `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(out, "fedramp", "vulnerability-detail-report.json"))), &report); err != nil {
		t.Fatal(err)
	}
	if report.URI != "https://provider.example/fedramp/overview" || report.Period.From != "2026-12-01T09:00:00Z" || report.Period.To != "2026-12-08T09:00:00Z" {
		t.Errorf("report = %+v", report)
	}
	evaluated := 0
	for _, v := range report.Vulns {
		if v["detection"].(map[string]any)["detectedAt"] != "2026-12-01T09:00:00Z" {
			t.Errorf("%v: the first detection was not kept", v["providerTrackingId"])
		}
		if v["providerTrackingId"] == id {
			evaluated++
			if v["currentRating"] != float64(2) || v["isLikelyExploitable"] != false || v["evaluationCompletedAt"] != "2026-12-02T10:00:00Z" {
				t.Errorf("evaluated entry = %v", v)
			}
		} else if _, ok := v["currentRating"]; ok {
			t.Errorf("%v has a rating nobody gave", v["providerTrackingId"])
		}
	}
	if evaluated != 1 {
		t.Errorf("the evaluation was applied to %d entries", evaluated)
	}
	var h evidence.History
	if err := json.Unmarshal([]byte(read(t, hist)), &h); err != nil || !h.LastReport.Equal(first.AddDate(0, 0, 7)) {
		t.Errorf("history: %v %v", err, h.LastReport)
	}
}

func TestEvidenceRefusesWhatMakesNoSense(t *testing.T) {
	scan, dir := libBundle(t), t.TempDir()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"KRN-1":{"evaluated_at":"2026-11-30T00:00:00Z","rating":9}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--bundle", scan}, "usage:"},
		{[]string{"--bundle", scan, "--out", dir, "--fedramp-class", "a"}, "It is b, c or d"},
		{[]string{"--bundle", scan, "--out", dir, "--fedramp-package-uri", "overview"}, "is not an address"},
		{[]string{"--bundle", scan, "--out", dir, "--since", "last month"}, "is not a date"},
		{[]string{"--bundle", scan, "--out", dir, "--aware", "CVE-2026-1"}, "it is written as"},
		{[]string{"--bundle", scan, "--out", dir, "--aware", "CVE-2026-1=2027-01-01"}, "has not happened yet"},
		{[]string{"--bundle", scan, "--out", dir, "--evaluations", bad}, "a number from 0 to 5"},
	} {
		var out bytes.Buffer
		if err := writeEvidence(c.args, &out, now); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args[2:], err)
		}
	}
}
