package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/evidence"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/finding"
)

// recording stands in for a scan, and writes the scan file a real one
// writes: the first scan finds two vulnerabilities and later ones find one.
func recording(t *testing.T) func(context.Context, []string, io.Writer, func(*plain.Report) error) error {
	scans := 0
	return func(_ context.Context, args []string, _ io.Writer, done func(*plain.Report) error) error {
		scans++
		const image = "registry.example/shop/web:1.0"
		found := func(pkg, id string) finding.Finding {
			return finding.Finding{ID: id + pkg, RuleID: id, Category: finding.CategoryVulnerability, Asset: "img", Severity: finding.SeverityHigh, FixedVersion: "2.0",
				Package: &finding.PackageRef{PackageID: "deb:" + pkg, Name: pkg, Version: "1.0", Type: "deb"}}
		}
		b := bundle.Bundle{Graph: asset.Graph{Assets: []asset.Asset{{ID: "img", Kind: asset.KindContainerImage, Name: image}}},
			Findings: []finding.Finding{found("openssl", "CVE-2026-0001")}}
		if scans == 1 {
			b.Findings = append(b.Findings, found("zlib", "CVE-2026-0002"))
		}
		var buf bytes.Buffer
		if err := b.Write(&buf); err != nil {
			return err
		}
		for i, a := range args {
			if a == "--output" && i+1 < len(args) {
				if err := os.WriteFile(args[i+1], buf.Bytes(), 0o600); err != nil {
					t.Error(err)
				}
			}
		}
		return done(uiReport())
	}
}

func unzip(t *testing.T, data string) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(strings.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		r.Close()
		out[f.Name] = string(b)
	}
	return out
}

// The console keeps the dates as scans finish, and hands over the auditor
// papers for any scan. The papers for a later scan show what has gone. The
// papers for an earlier one know nothing of what came after.
func TestTheConsoleHandsOverPapersForAuditors(t *testing.T) {
	dir := t.TempDir()
	u := startUI(t, dir, recording(t))
	u.signIn()
	first := u.scan("registry.example/shop/web:1.0")
	u.s.sending.Wait()
	second := u.scan("registry.example/shop/web:1.0")
	// The history is added to just after a scan shows as done.
	u.s.sending.Wait()

	histPath := filepath.Join(dir, "evidence-history.json")
	info, err := os.Stat(histPath)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("history: %v %v", err, info)
	}
	before := read(t, histPath)
	var hist evidence.History
	if err := json.Unmarshal([]byte(before), &hist); err != nil || len(hist.Items) != 2 {
		t.Fatalf("history = %v %+v", err, hist)
	}
	gone := evidence.TrackingID("registry.example/shop/web", "zlib", "CVE-2026-0002")
	if hist.Items[gone] == nil || hist.Items[gone].GoneAt.IsZero() {
		t.Errorf("the second scan did not record that %s had gone: %+v", gone, hist.Items[gone])
	}

	code, body := u.do("GET", "/scan/"+second+"/download/auditor-papers.zip", "", nil)
	if code != 200 {
		t.Fatalf("download: %d %s", code, body)
	}
	files := unzip(t, body)
	for _, name := range []string{"README.md", "fedramp/vulnerability-detail-report.json", "fedramp/monthly-report.md", "eu-cra/draft-notices.md", "pci-dss/evidence.md"} {
		if files["auditor-papers/"+name] == "" {
			t.Errorf("the pack has no %s", name)
		}
	}
	monthly := files["auditor-papers/fedramp/monthly-report.md"]
	if !strings.Contains(monthly, "| No longer detected, so remediated, in this period | 1 |") || !strings.Contains(monthly, "| Open now | 1 |") {
		t.Errorf("monthly report of the second scan:\n%s", monthly)
	}
	var report struct {
		Vulns []struct {
			ID        string `json:"providerTrackingId"`
			Detection struct {
				At string `json:"detectedAt"`
			} `json:"detection"`
			Disposition string `json:"finalDisposition"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal([]byte(files["auditor-papers/fedramp/vulnerability-detail-report.json"]), &report); err != nil || len(report.Vulns) != 2 {
		t.Fatalf("%v %+v", err, report)
	}
	kept := evidence.TrackingID("registry.example/shop/web", "openssl", "CVE-2026-0001")
	for _, v := range report.Vulns {
		switch v.ID {
		case gone:
			if v.Disposition != "Remediated" {
				t.Errorf("%s = %+v", gone, v)
			}
		case kept:
			// Dated from the first scan that found it, not this one.
			if v.Disposition != "" || v.Detection.At != hist.Items[kept].DetectedAt.Format("2006-01-02T15:04:05Z") {
				t.Errorf("%s = %+v, first found %s", kept, v, hist.Items[kept].DetectedAt)
			}
		}
	}

	// The papers for the first scan are as the first scan saw things.
	_, body = u.do("GET", "/scan/"+first+"/download/auditor-papers.zip", "", nil)
	if early := unzip(t, body)["auditor-papers/fedramp/monthly-report.md"]; !strings.Contains(early, "| Open now | 2 |") || !strings.Contains(early, "| No longer detected, so remediated, in this period | 0 |") {
		t.Errorf("monthly report of the first scan:\n%s", early)
	}
	// Downloading is reading: it changed nothing.
	if read(t, histPath) != before {
		t.Error("a download changed the history")
	}
	found := false
	for _, e := range u.activity() {
		found = found || (e.Action == "downloaded a report" && e.Detail == "auditor-papers.zip")
	}
	if !found {
		t.Error("the download is not in the activity record")
	}
}

// What only the organisation knows goes in once, in the console, and is
// in the papers from then on: its FedRAMP class, where its package is, its
// product's name, and its own evaluations.
func TestThePapersUseWhatTheOrganisationSaysAboutItself(t *testing.T) {
	dir := t.TempDir()
	u := startUI(t, dir, recording(t))
	u.signIn()
	id := u.scan("registry.example/shop/web:1.0")
	u.s.sending.Wait()

	pack := func() map[string]string {
		code, body := u.do("GET", "/scan/"+id+"/download/auditor-papers.zip", "", nil)
		if code != 200 {
			t.Fatalf("download: %d %s", code, body)
		}
		return unzip(t, body)
	}
	before := pack()["auditor-papers/fedramp/monthly-report.md"]
	if !strings.Contains(before, "fedramp-class") && !strings.Contains(strings.ToLower(before), "class") {
		t.Fatalf("with no class set the report should say so:\n%s", before)
	}

	// What is refused.
	for _, bad := range []string{
		`{"fedramp_class":"a"}`,
		`{"fedramp_class":"b","fedramp_package_uri":"not an address"}`,
		`{"fedramp_class":"b","fedramp_package_uri":"javascript:alert(1)"}`,
		`{"product":"two\nlines"}`,
		`{"fedramp_class":"b","something_else":1}`,
	} {
		if code, body := u.do("POST", "/api/papers", bad, nil); code != 400 {
			t.Errorf("%s was accepted: %d %s", bad, code, body)
		}
	}
	code, body := u.do("POST", "/api/papers", `{"fedramp_class":"C","fedramp_package_uri":"https://example.com/fedramp/overview","product":"Shop API","product_version":"1.4"}`, nil)
	if code != 200 || !strings.Contains(body, `"fedramp_class":"c"`) {
		t.Fatalf("save: %d %s", code, body)
	}
	if info, err := os.Stat(filepath.Join(dir, "papers-settings.json")); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the settings file: %v %v", err, info)
	}
	after := pack()
	report := after["auditor-papers/fedramp/vulnerability-detail-report.json"]
	if !strings.Contains(report, "https://example.com/fedramp/overview") {
		t.Errorf("the package address is not in the FedRAMP report")
	}
	if after["auditor-papers/fedramp/monthly-report.md"] == before {
		t.Error("setting the class changed nothing in the monthly report")
	}
	// The product name is for the European notices, which are drafted
	// only when something in the product is being exploited.
	if code, body := u.do("GET", "/api/papers", "", nil); code != 200 || !strings.Contains(body, `"product":"Shop API"`) || !strings.Contains(body, `"product_version":"1.4"`) {
		t.Errorf("the product name was not kept: %d %s", code, body)
	}

	// Evaluations: the file from the papers, filled in.
	todo := after["auditor-papers/fedramp/evaluations-to-fill-in.json"]
	var lines map[string]map[string]any
	if err := json.Unmarshal([]byte(todo), &lines); err != nil || len(lines) == 0 {
		t.Fatalf("evaluations-to-fill-in.json: %v %q", err, todo)
	}
	var one string
	for k := range lines {
		one = k
		break
	}
	u.s.mu.Lock()
	finished := u.s.scans[id].Finished
	u.s.mu.Unlock()
	lines[one]["evaluated_at"] = finished.Add(-time.Minute).UTC().Format(time.RFC3339)
	lines[one]["likely_exploitable"], lines[one]["internet_reachable"], lines[one]["rating"] = false, false, 2
	filled, _ := json.Marshal(lines)
	if code, body := u.do("POST", "/api/papers/evaluations", `{"`+one+`":{"rating":9,"evaluated_at":"2026-01-01T00:00:00Z"}}`, nil); code != 400 {
		t.Errorf("a rating of 9 was accepted: %d %s", code, body)
	}
	if code, body := u.do("POST", "/api/papers/evaluations", `[1,2]`, nil); code != 400 {
		t.Errorf("a file of another shape was accepted: %d %s", code, body)
	}
	code, body = u.do("POST", "/api/papers/evaluations", string(filled), nil)
	if code != 200 || !strings.Contains(body, `"evaluations":1`) {
		t.Fatalf("upload: %d %s", code, body)
	}
	evaluated := pack()
	var left map[string]any
	if err := json.Unmarshal([]byte(evaluated["auditor-papers/fedramp/evaluations-to-fill-in.json"]), &left); err == nil && len(left) != len(lines)-1 {
		t.Errorf("after one evaluation %d are left to fill in, of %d", len(left), len(lines))
	}
	// Reading the settings shows how many, and not the evaluations.
	if code, body := u.do("GET", "/api/papers", "", nil); code != 200 || !strings.Contains(body, `"evaluations":1`) || strings.Contains(body, one) {
		t.Errorf("reading the settings: %d %s", code, body)
	}
	if code, body := u.do("POST", "/api/papers/evaluations", `{}`, nil); code != 200 || !strings.Contains(body, `"evaluations":0`) {
		t.Errorf("removing them: %d %s", code, body)
	}
	seen := map[string]bool{}
	for _, e := range u.activity() {
		seen[e.Action] = true
	}
	if !seen["changed the settings for auditor papers"] || !seen["uploaded evaluations for auditor papers"] {
		t.Errorf("the activity record: %v", seen)
	}
}
