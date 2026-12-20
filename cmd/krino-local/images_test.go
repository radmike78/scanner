package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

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

// Generated records and a disposable signer exercise projection and expiry,
// not the publisher's accuracy or customer scanner qualification.
func TestImageResearchScope(t *testing.T) {
	now := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	record := func(id string, listed bool) map[string]any {
		raw := fmt.Sprintf(`{"cveMetadata":{"state":"PUBLISHED","cveId":%q,"datePublished":"2025-01-02T00:00:00Z","dateUpdated":"2026-05-01T00:00:00Z"}}`, id)
		return map[string]any{"source": "cveawg.mitre.org", "record": []byte(raw), "kev_listed": listed}
	}
	const a, b, c, d = "CVE-2025-1111", "CVE-2025-2222", "CVE-2025-3333", "CVE-2025-4444"
	expires := now.Add(time.Hour)
	data, err := json.Marshal(map[string]any{
		"schema": "krino.research/v1", "retrieved": now, "expires": expires,
		"kev":     report.SignalRevision{Published: now.Add(-time.Hour), Digest: strings.Repeat("a", 64)},
		"entries": []any{record(a, true), record(b, false), record(c, true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	index, err := report.VerifyResearch(bytes.NewReader(data), bytes.NewReader(ed25519.Sign(priv, data)), bytes.NewReader(key), pin, now)
	if err != nil {
		t.Fatal(err)
	}
	id := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	p := &report.Portfolio{}
	for _, asset := range []string{id, other} {
		p.Coverage = append(p.Coverage, report.RunCoverage{Asset: asset, App: "one", Kind: "oci_image", Engine: "trivy", Status: "unavailable"})
	}
	for _, cve := range []string{a, a, b, c, d} {
		f := report.Instance{Identity: report.Identity{Asset: id, Kind: "oci_image", App: "one", Advisory: cve}}
		if cve == c {
			f.Asset = other
		}
		if cve == b {
			f.Evidence = []report.Evidence{{Context: &report.RiskContext{KEV: "listed"}}}
		}
		p.Findings = append(p.Findings, f)
	}
	p.AttachResearch(index, now)
	rows := imageRecords(entry{}, p)
	for _, r := range rows {
		r.correlate(p.Research, now)
	}
	first, second := rows[0], rows[1]
	result := first.Research
	if result == nil || result.Revision != pin || !result.Expires.Equal(expires) || result.KEV == nil ||
		!slices.Equal(result.Matched, []string{a, b}) || !slices.Equal(result.Listed, []string{a}) ||
		!slices.Equal(first.KEV, []string{b}) || !slices.Equal(second.Research.Listed, []string{c}) ||
		len(first.CVEs) != 3 || first.Instances != 4 || first.Complete != 0 {
		t.Fatal("scope, scanner disagreement or incomplete coverage lost")
	}
	for _, at := range []time.Time{now.Add(-time.Second), expires} {
		first.correlate(index, at)
		if first.Research != nil || !slices.Equal(first.KEV, []string{b}) {
			t.Fatal("historical scanner claim conflated with stale research")
		}
	}
	index.KEV = nil
	first.correlate(index, now)
	if first.Research.KEV != nil || len(first.Research.Listed) != 0 || len(first.Research.Matched) != 2 {
		t.Fatal("absent KEV source turned into coverage")
	}
	first.correlate(nil, now)
	if first.Research != nil {
		t.Fatal("retained unavailable intelligence")
	}
}
