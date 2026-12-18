package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/report"
)

func TestImageHistoryAccess(t *testing.T) {
	for _, tc := range []struct {
		role, credential string
		want             int
	}{
		{"", "", 403}, {"approver", strings.Repeat("e", 64), 403}, {"analyst", "", 403}, {"analyst", strings.Repeat("a", 64), 429},
	} {
		r := httptest.NewRequest("GET", "/local/image-history", nil)
		r.Header.Set("X-Local-Role", tc.role)
		r.Header.Set("X-Local-Key", tc.credential)
		w := httptest.NewRecorder()
		s := localService{pages: make(chan struct{})}
		s.imageHistory(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s got %d", tc.role, w.Code)
		}
	}
}

func TestImageHistoryScope(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/results.json")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := report.ImportResults(bytes.NewReader(raw), &buf); err != nil {
		t.Fatal(err)
	}
	p, err := report.ReadPortfolio(&buf, false, "")
	if err != nil {
		t.Fatal(err)
	}
	rows := imageRecords(entry{ID: "job", Profile: "blue"}, p)
	if len(rows) != 2 {
		t.Fatal(rows)
	}
	for _, r := range rows {
		if !r.Example || r.Profile != "blue" || r.Job != "job" || r.Origin != "Imported evidence" || r.Snapshot != p.Digest || r.Inventory || r.Instances == 0 || r.Platform != "" || len(r.Engines) != 4 {
			t.Fatal(r)
		}
		if !slices.Equal(r.CVEs, []string{"CVE-2099-90001"}) {
			t.Fatal(r.CVEs)
		}
	}
	if rows[0].Complete+rows[1].Complete != 5 || rows[0].Instances+rows[1].Instances != p.Totals.Instances {
		t.Fatal("coverage changed")
	}
}

func TestImageIdentityAndCounts(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	p := &report.Portfolio{}
	for _, kind := range []string{"software_artifact", "host", "pod", "running_container"} {
		p.Coverage = []report.RunCoverage{{Asset: id, Kind: kind}}
		if len(imageRecords(entry{}, p)) != 0 {
			t.Fatal("foreign asset matched", kind)
		}
	}
	p.Coverage = []report.RunCoverage{{Asset: id, App: "a", Engine: "trivy", Kind: "oci_image", Status: "unavailable"}, {Asset: "latest", Kind: "container"}}
	p.Inventories = []report.PackageInventory{{Manifest: id, Platform: "linux/amd64"}}
	r := imageRecords(entry{}, p)
	if len(r) != 1 || r[0].Platform != "linux/amd64" || !r[0].Inventory || r[0].Complete != 0 || r[0].Priority != "" {
		t.Fatal(r)
	}
	p.Inventories = nil
	for i, platform := range []string{"linux/amd64", "linux/arm64"} {
		f := report.Instance{Identity: report.Identity{App: "a", Asset: id, Kind: "oci_image", Advisory: "CVE-2099-10000", Component: []string{"first", "second"}[i]}, Risk: report.Priority{Level: []string{"Urgent", "Routine"}[i]}, Conflict: i == 0}
		f.Evidence = []report.Evidence{{Package: &report.PackageScope{Platform: platform}, Context: &report.RiskContext{KEV: "listed"}}}
		p.Findings = append(p.Findings, f)
	}
	row := imageRecords(entry{}, p)[0]
	if !row.Conflict || row.Instances != 2 || len(row.CVEs) != 1 || len(row.KEV) != 1 || row.Disputes != 1 || row.Priority != "Urgent" {
		t.Fatal(row)
	}
}
