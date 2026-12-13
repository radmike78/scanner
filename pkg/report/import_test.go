package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func importSample(t *testing.T) ([]byte, *Portfolio) {
	t.Helper()
	var buf bytes.Buffer
	gaps, err := ImportResults(bytes.NewReader(sample(t, "results")), &buf)
	if err != nil || gaps != 3 {
		t.Fatal(gaps, err)
	}
	return buf.Bytes(), readSample(t, buf.Bytes(), "")
}
func TestFourSourceResults(t *testing.T) {
	data, p := importSample(t)
	again, _ := importSample(t)
	if !bytes.Equal(data, again) || p.Totals != (Counts{Assets: 2, Gaps: 3, Observations: 6, Advisories: 2, Instances: 3, Conflicts: 1}) || len(p.Coverage) != 8 {
		t.Fatal(p.Totals)
	}
	if p.Overlap.AllReported != 1 || p.Overlap.More != 1 || p.Overlap.One != 2 || len(p.Actions) != 1 || p.Actions[0].App != "Demo billing" {
		t.Fatal(p.Overlap, p.Actions)
	}
	var raw struct {
		Assets []struct {
			Runs []struct{ Report json.RawMessage }
		}
	}
	if err := json.Unmarshal(sample(t, "results"), &raw); err != nil {
		t.Fatal(err)
	}
	expected := fmt.Sprintf("%x", sha256.Sum256(raw.Assets[0].Runs[2].Report))
	for _, format := range []string{"json", "html", "csv"} {
		text := export(t, p, format)
		for _, want := range []string{expected, "GHSA-DEMO-0000-0001", "DEMO-ONLY-2", "CVE-2099-90001", "timed_out", "missing", "unavailable", "1.2", "1.1", "example-advisories"} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s lost %s", format, want)
			}
		}
	}
	checkout := readSample(t, data, "Demo checkout")
	if checkout.Totals.Gaps != 0 || len(checkout.Findings) != 2 || len(checkout.Findings[0].Evidence) != 4 || len(checkout.Findings[0].Overlap.SharedLineages) != 1 || !checkout.Findings[0].Conflict || checkout.Findings[1].Decision != nil || checkout.Findings[1].Engines[0] != "trivy" {
		t.Fatal("lost source evidence or altered independent disposition")
	}
}

func TestSignedImportedSnapshot(t *testing.T) {
	data, _ := importSample(t)
	f := newSignedFixture(t)
	var s snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	f.policy.Assets = nil
	f.policy.From = s.Captured.Add(-time.Minute)
	f.policy.Expires = s.Captured.Add(time.Hour)
	for _, a := range s.Assets {
		p := requiredAsset{ID: a.ID, App: a.App, Kind: a.Kind}
		for _, e := range a.Expected {
			spec := requiredEngine{Engine: e, Version: "synthetic", Feed: "demo"}
			for _, r := range a.Runs {
				if r.Engine == e && r.Status == "complete" {
					spec.Version, spec.Feed, spec.Lineage = r.Version, r.Feed, r.Lineage
				}
			}
			p.Engines = append(p.Engines, spec)
		}
		f.policy.Assets = append(f.policy.Assets, p)
	}
	sig := ed25519.Sign(f.private, data)
	read := func() (*Portfolio, error) {
		return ReadVerifiedPortfolio(bytes.NewReader(data), bytes.NewReader(sig), bytes.NewReader(f.public), bytes.NewReader(fixtureBytes(t, f.policy)), "Demo checkout", s.Captured.Add(time.Minute))
	}
	p, err := read()
	if err != nil || p.Authentication == nil || p.Authentication.Gaps != 3 || p.Totals.Gaps != 0 {
		t.Fatal(p, err)
	}
	data = bytes.Replace(data, []byte("GHSA-DEMO"), []byte("GHSA-EDIT"), 1)
	if _, err = read(); err == nil {
		t.Fatal("modified provenance accepted")
	}
}

func TestInvalidResultsAtomic(t *testing.T) {
	input := string(sample(t, "results"))
	a := strings.Repeat("a", 64)
	changes := [][2]string{
		{`"krino.results/v1"`, `"krino.results/v2"`},
		{`"assets":`, `"path":"/untrusted","assets":`},
		{`"schema":`, `"schema":"krino.results/v1","schema":`},
		{`"engine": "clair"`, `"engine":"grype"`},
		{`"engine": "grype"`, `"engine":"other"`},
		{`"status": "timed_out"`, `"status": "complete"`},
		{`"status": "complete"`, `"status": "unsupported"`},
		{`"id": "os/demo-data"`, `"id":"os/demo-lib"`},
		{`"clair_id": "8"`, `"clair_id":"7"`},
		{`"version": "0.122.1"`, `"version":"different"`},
		{`"manifest_hash": "sha256:` + a, `"manifest_hash":"sha256:` + strings.Repeat("b", 64)},
		{`"manifestDigest": "sha256:` + a, `"manifestDigest":"sha256:` + strings.Repeat("b", 64)},
		{`"example.invalid/demo@sha256:` + a + `"`, `"a@sha256:` + a + `","b@sha256:other"`},
		{`"7": [`, `"9":[`},
		{`"7": [`, `"7":["42",`},
		{`"7": [`, `"7":["999",`},
		{`"package_vulnerabilities":`, `"omitted":`},
		{`"PkgName": "demo-lib"`, `"PkgName":"unknown"`},
		{`"relatedVulnerabilities": [`, `"relatedVulnerabilities":[{"id":"CVE-2099-44444"},`},
		{`"versions": [`, `"versions":["1.4",`},
		{`"type": "image"`, `"type":"sbom-file"`},
	}
	for i, pair := range changes {
		v := strings.Replace(input, pair[0], pair[1], 1)
		if v == input {
			t.Fatal("invalid mutation", i)
		}
		var out bytes.Buffer
		if _, err := ImportResults(strings.NewReader(v), &out); err == nil || out.Len() != 0 || strings.Contains(err.Error(), "untrusted") {
			t.Fatal(i, err)
		}
	}
	if _, err := ImportResults(strings.NewReader(input+strings.Repeat(" ", maxSnapshotBytes)), io.Discard); err == nil {
		t.Error("oversize input")
	}
}
func FuzzResultImport(f *testing.F) {
	f.Add([]byte(`{"schema":"krino.results/v1","captured_at":"2026-12-13T00:00:00Z","assets":[{"id":"sha256:` + strings.Repeat("a", 64) + `","application":"a","components":[{"type":"deb","id":"a","name":"b","version":"1"}],"runs":[]}]}`))
	f.Add(sample(f, "results"))
	f.Add([]byte(`{"assets":[null]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		gaps, err := ImportResults(bytes.NewReader(data), &out)
		if err != nil {
			if out.Len() != 0 {
				t.Fatal("invalid document emitted bytes")
			}
			return
		}
		p, err := ReadPortfolio(&out, false, "")
		if err != nil || p.Totals.Gaps != gaps {
			t.Fatal("unreadable output or coverage mismatch", err)
		}
	})
}

func TestClairReferencesAndPrivacy(t *testing.T) {
	raw := string(sample(t, "results"))
	for _, change := range [][2]string{
		{`"package_vulnerabilities": {`, `"package_vulnerabilities":{"8":["999"],`},
		{`"id": "42"`, `"id":"wrong"`},
		{`"manifest_hash":`, `"manifest_hash":null,"manifest_hash":`},
		{`"vulnerabilities": {`, `"vulnerabilities":{"unused":{"id":"unused","name":"orphan"},`},
		{`"clair_id": "7"`, `"clair_id":"9"`},
		{`"status": "timed_out"`, `"status":"not_selected","report":{}`},
	} {
		bad := strings.Replace(raw, change[0], change[1], 1)
		if bad == raw {
			t.Fatal(change)
		}
		if _, err := ImportResults(strings.NewReader(bad), io.Discard); err == nil {
			t.Fatal("broken link accepted")
		}
	}
	raw = strings.Replace(raw, `"normalized_severity":`, `"description":"private-fixture-only","links":"https://example.invalid","normalized_severity":`, 1)
	raw = strings.Replace(raw, `"DEMO-ONLY-2"`, `"=danger<unsafe>"`, 1)
	var out bytes.Buffer
	if _, err := ImportResults(strings.NewReader(raw), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "private-fixture-only") || strings.Contains(out.String(), "example.invalid") {
		t.Fatal("copied raw source fields")
	}
	p := readSample(t, out.Bytes(), "")
	if strings.Contains(export(t, p, "html"), "<unsafe>") || !strings.Contains(export(t, p, "csv"), "'=danger") {
		t.Fatal("unsafe export")
	}
}

func TestExternalDispositions(t *testing.T) {
	raw := string(sample(t, "results"))
	for _, change := range [][2]string{
		{`"matches":`, `"ignoredMatches":[{}],"matches":`},
		{`"Class":`, `"ModifiedFindings":[{}],"Class":`},
		{`"Status": "fixed"`, `"Status":"unsupported-state"`},
	} {
		bad := strings.Replace(raw, change[0], change[1], 1)
		if _, err := ImportResults(strings.NewReader(bad), io.Discard); err == nil {
			t.Fatal("silently accepted unrepresented evidence")
		}
	}
	raw = strings.Replace(raw, `"Status": "fixed"`, `"Status":"not_affected"`, 1)
	raw = strings.Replace(raw, `"priority":`, `"disposition":"affected","priority":`, 1)
	var out bytes.Buffer
	if _, err := ImportResults(strings.NewReader(raw), &out); err != nil {
		t.Fatal(err)
	}
	f := readSample(t, out.Bytes(), "Demo checkout").Findings[0]
	if f.Proposal != "" || f.Decision != nil || !strings.Contains(strings.Join(f.Overlap.Disagreements, ","), "affectedness") {
		t.Fatal("lost affectedness dispute")
	}
	for _, e := range f.Evidence {
		if e.Engine == "trivy" && (e.Disposition != "not_affected" || e.Proposal != "") {
			t.Fatal("misread negative claim")
		}
	}
}

func BenchmarkResultImport(b *testing.B) {
	data := sample(b, "results")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if gaps, err := ImportResults(bytes.NewReader(data), io.Discard); err != nil || gaps != 3 {
			b.Fatal(err, gaps)
		}
	}
}
