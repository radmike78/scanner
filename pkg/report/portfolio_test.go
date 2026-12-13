package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func sample(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readSample(t testing.TB, raw []byte, app string) *Portfolio {
	t.Helper()
	p, err := ReadPortfolio(bytes.NewReader(raw), false, app)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func export(t testing.TB, p *Portfolio, format string) string {
	t.Helper()
	var b strings.Builder
	if err := p.Write(&b, format); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestPortfolioTotals(t *testing.T) {
	raw := sample(t, "portfolio")
	p := readSample(t, raw, "")
	if p.Totals != (Counts{Assets: 3, Gaps: 3, Observations: 6, Advisories: 3, Instances: 4, Conflicts: 1}) || p.Digest != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal(p.Totals)
	}
	if len(p.Actions) != 1 || p.Actions[0].Instances != 3 || p.Actions[0].Assets != 2 || !slices.Equal(p.Actions[0].Advisories, []string{"DEMO-101", "DEMO-102"}) {
		t.Fatal(p.Actions)
	}
	if !p.Findings[2].Conflict || len(p.Findings[2].Evidence) != 2 || p.Findings[2].Proposal != "" {
		t.Fatal(p.Findings[2])
	}
	if len(p.Findings[1].Engines) != 1 || p.Findings[1].Conflict {
		t.Fatal("single source treated as disputed")
	}
	if len(p.Coverage) != 7 || p.Coverage[6].Status != "missing" {
		t.Fatal(p.Coverage)
	}
	if p.Findings[0].Evidence[0].Ordinal != 1 || p.Findings[0].Evidence[0].Engine != "krino" {
		t.Fatal("lost provenance")
	}
	for _, format := range []string{"json", "csv", "html"} {
		s := export(t, p, format)
		if s != export(t, readSample(t, raw, ""), format) {
			t.Fatal("unstable output", format)
		}
		for _, v := range []string{p.Digest, "missing", "unsupported", "timed_out", "1.8", "1.9", "0.12", "synthetic-1"} {
			if !strings.Contains(s, v) {
				t.Errorf("%s omitted %q", format, v)
			}
		}
	}
}

func TestPortfolioComparison(t *testing.T) {
	raw := sample(t, "portfolio")
	p := readSample(t, raw, "Billing")
	old := readSample(t, sample(t, "portfolio-previous"), "Billing")
	if err := p.Compare(old); err != nil {
		t.Fatal(err)
	}
	h := p.History
	if h.Retained != 1 || len(h.Added) != 3 || len(h.Absent) != 1 || h.Absent[0].Advisory != "DEMO-099" || p.Totals.Gaps != 1 {
		t.Fatal(h)
	}
	for _, format := range []string{"json", "csv", "html"} {
		s := export(t, p, format)
		if strings.Contains(s, "Forecast") || !strings.Contains(s, "DEMO-099") || !strings.Contains(s, old.Digest) {
			t.Error("history or filter", format)
		}
	}
	if old.Compare(p) == nil || p.Compare(p) == nil || readSample(t, raw, "").Compare(old) == nil {
		t.Fatal("invalid comparison accepted")
	}
	if _, err := ReadPortfolio(bytes.NewReader(raw), false, "no-app"); err == nil {
		t.Fatal("empty scope appeared valid")
	}
}

func TestPortfolioBundle(t *testing.T) {
	for name, count := range map[string]int{"example-bundle": 5, "windows-bundle": 3} {
		raw := sample(t, name)
		p, err := ReadPortfolio(bytes.NewReader(raw), true, "")
		if err != nil {
			t.Fatal(err)
		}
		if p.Totals.Observations != count || p.Totals.Gaps != p.Totals.Assets {
			t.Fatal(p.Totals)
		}
		for _, format := range []string{"json", "csv", "html"} {
			if strings.Contains(export(t, p, format), "quay.io/acme") {
				t.Fatal("raw registry reference exported")
			}
		}
		if _, err := ReadPortfolio(bytes.NewReader(append(raw, '{', '}')), true, ""); err == nil {
			t.Fatal("trailing bundle accepted")
		}
	}
}

func TestPortfolioDuplicates(t *testing.T) {
	var s snapshot
	if err := json.Unmarshal(sample(t, "portfolio"), &s); err != nil {
		t.Fatal(err)
	}
	r := &s.Assets[0].Runs[0]
	o := r.Observations[0]
	r.Observations = append(r.Observations, o)
	o.Component = "/other/catalog"
	r.Observations = append(r.Observations, o)
	b, _ := json.Marshal(s)
	p := readSample(t, b, "")
	if p.Totals.Instances != 5 || p.Totals.Observations != 8 || len(p.Findings[0].Evidence) != 3 || len(p.Findings[0].Engines) != 2 || p.Actions[0].Instances != 4 {
		t.Fatal(p.Totals)
	}
	slices.Reverse(s.Assets)
	b, _ = json.Marshal(s)
	reordered := readSample(t, b, "")
	reordered.Digest = p.Digest
	if !reflect.DeepEqual(reordered, p) {
		t.Fatal("asset order changed results")
	}
}

func TestPortfolioRejectsAmbiguity(t *testing.T) {
	raw := string(sample(t, "portfolio"))
	for _, pair := range [][2]string{
		{"krino.snapshot/v1", "krino.snapshot/v2"},
		{"\"schema\"", "\"schema\":\"wrong\",\"schema\""},
		{"\"schema\"", "\"Schema\""},
		{"\"schema\"", "\"hidden\":\"secret-sentinel\",\"schema\""},
		{"billing-worker", "billing-image"},
		{"\"krino\", \"trivy\"", "\"krino\", \"krino\""},
		{"\"engine\": \"trivy\"", "\"engine\": \"krino\""},
		{"\"engine\": \"trivy\"", "\"engine\": \"surprise\""},
		{"\"complete\"", "\"clean\""},
		{"\"complete\"", "\"unsupported\""},
		{"\"observations\": []", "\"observations\": null"},
		{"\"observations\": []", "\"version\": \"change\""},
		{"\"version\": \"demo\", ", ""},
		{"Billing", "Billing\\u000a"},
		{"0.12", "1.01"},
	} {
		input := strings.Replace(raw, pair[0], pair[1], 1)
		if input == raw {
			t.Fatal("bad fixture", pair)
		}
		if _, err := ReadPortfolio(strings.NewReader(input), false, ""); err == nil || strings.Contains(err.Error(), "secret-sentinel") {
			t.Errorf("unsafe acceptance or diagnostic %q", pair)
		}
	}
	for _, input := range []string{raw + "{}", strings.Repeat(" ", maxSnapshotBytes+1), strings.Repeat("[", 33) + strings.Repeat("]", 33)} {
		if _, err := ReadPortfolio(strings.NewReader(input), false, ""); err == nil {
			t.Fatal("unbounded or trailing data accepted")
		}
	}
}

func TestIncompleteRunsStayVisible(t *testing.T) {
	raw := string(sample(t, "portfolio"))
	for _, status := range []string{"failed", "partial", "timed_out", "cancelled", "unknown", "stale", "unavailable", "not_selected", "unsupported"} {
		p := readSample(t, []byte(strings.Replace(raw, "unsupported", status, 1)), "Forecast")
		if p.Totals.Gaps != 2 || p.Totals.Instances != 0 || p.Coverage[0].Status != status {
			t.Fatal(status, p.Totals)
		}
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestPortfolioExportSafety(t *testing.T) {
	raw := string(sample(t, "portfolio"))
	raw = strings.ReplaceAll(raw, "Billing", "<script>alert(1)</script>")
	raw = strings.ReplaceAll(raw, "Rebuild billing with catalog 2.3", "=1+2")
	p := readSample(t, []byte(raw), "")
	html := export(t, p, "html")
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, "default-src 'none'") {
		t.Fatal("unsafe HTML")
	}
	rows, err := csv.NewReader(strings.NewReader(export(t, p, "csv"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	observed, coverage, guarded := 0, 0, 0
	for _, r := range rows {
		if r[0] == "observation" {
			observed++
		}
		if r[0] == "coverage" {
			coverage++
		}
		for _, v := range r {
			if v == "=1+2" {
				t.Fatal("formula reached export")
			}
			if v == "'=1+2" {
				guarded++
			}
		}
	}
	if observed != p.Totals.Observations || coverage != len(p.Coverage) || guarded != 5 {
		t.Fatal(observed, coverage, guarded)
	}
	for _, format := range []string{"csv", "json", "html"} {
		if err := p.Write(failedWriter{}, format); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(format, err)
		}
	}
}

func FuzzPortfolio(f *testing.F) {
	f.Add(sample(f, "portfolio"))
	f.Add(sample(f, "workloads"))
	f.Add(sample(f, "coordination"))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ReadPortfolio(bytes.NewReader(raw), false, "")
		if err != nil {
			return
		}
		sum := 0
		for _, r := range p.Coverage {
			sum += r.Observations
		}
		if sum != p.Totals.Observations || p.Totals.Instances > sum || p.Totals.Advisories > p.Totals.Instances {
			t.Fatal("inconsistent counts")
		}
		waves := map[string]int{}
		for _, step := range p.Order {
			if step.Wave < 1 || waves[step.Asset] != 0 {
				t.Fatal("invalid review wave")
			}
			waves[step.Asset] = step.Wave
			for _, dep := range step.Requires {
				if waves[dep] < 1 || waves[dep] >= step.Wave {
					t.Fatal("invalid prerequisite ordering")
				}
			}
		}
		shared := 0
		for _, a := range p.Shared {
			shared += a.Instances
			if a.Urgent > a.Instances || len(a.Applications) < 2 || len(a.Advisories) > a.Instances || a.Assets > a.Instances {
				t.Fatal("invalid shared estimate")
			}
		}
		if shared > p.Totals.Instances || len(p.Checks) > 10000 {
			t.Fatal("assessment count overflow")
		}
		if err := p.Write(io.Discard, "json"); err != nil {
			t.Fatal(err)
		}
	})
}

func BenchmarkPortfolio(b *testing.B) {
	raw := sample(b, "portfolio")
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		readSample(b, raw, "")
	}
}

func TestDispositionNeedsReview(t *testing.T) {
	raw := strings.Replace(string(sample(t, "portfolio")), `"epss": 0.12`, `"epss": 0, "disposition": "not_affected"`, 1)
	p := readSample(t, []byte(raw), "")
	if p.Actions[0].Instances != 2 || p.Totals.Instances != 4 || p.Findings[0].Proposal != "" {
		t.Fatal("incorrect proposal or lost evidence")
	}
	for _, format := range []string{"json", "csv", "html"} {
		if !strings.Contains(export(t, p, format), "not_affected") {
			t.Error("lost disposition", format)
		}
	}
	if !strings.Contains(export(t, p, "html"), "EPSS 0 ") {
		t.Error("explicit zero lost")
	}
	b, err := ReadPortfolio(bytes.NewReader(sample(t, "example-bundle")), true, "")
	if err != nil || !strings.Contains(export(t, b, "json"), "not_affected") {
		t.Fatal("lost VEX claim", err)
	}
}
