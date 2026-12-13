package report

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestCoordination(t *testing.T) {
	raw := sample(t, "coordination")
	p := readSample(t, raw, "")
	if len(p.Shared) != 1 || len(p.Order) != 2 || p.Order[1].Wave != 2 || p.Order[0].Asset != "catalog-api" {
		t.Fatal(p.Shared, p.Order)
	}
	a := p.Shared[0]
	if a.Urgent != 1 || a.Instances != 3 || len(a.Advisories) != 2 || a.Assets != 2 || p.Findings[2].Risk.Level != "High" {
		t.Fatal(a, p.Findings)
	}
	for _, fmt := range []string{"html", "csv", "json"} {
		out := export(t, p, fmt)
		if !strings.Contains(out, "high potential impact") || !strings.Contains(out, "business impact") {
			t.Error(fmt)
		}
	}
	scoped := readSample(t, raw, "Checkout")
	if len(scoped.Shared) > 0 || !scoped.ScopedOrder || strings.Contains(export(t, scoped, "json"), "catalog-api") {
		t.Fatal("prerequisite scope leak")
	}
	for _, r := range []string{`"status":"partial"`, `"status":"stale"`} {
		if len(readSample(t, bytes.Replace(raw, []byte(`"status":"complete"`), []byte(r), 1), "").Shared) != 0 {
			t.Fatal("incomplete source")
		}
	}
	for _, change := range [][2]string{
		{`"catalog-api"]`, `"missing"]`}, {`"catalog-api"]`, `"catalog-api","catalog-api"]`},
		{`"id":"catalog-api"`, `"id":"catalog-api","review_after":["checkout-api"]`},
		{`"cvss":6.4`, `"cvss":10.5`}, {`"exposure":"public"`, `"exposure":"unknown-field"`},
	} {
		invalid := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if _, err := ReadPortfolio(bytes.NewReader(invalid), false, "Checkout"); err == nil {
			t.Error("accepted", change)
		}
	}
}

func TestNoSyntheticRiskCombination(t *testing.T) {
	f := Instance{Evidence: []Evidence{
		{Engine: "a", Severity: "medium", Context: &RiskContext{Exposure: "public"}},
		{Engine: "b", Context: &RiskContext{Exposure: "internal", Business: "critical", Runtime: "executed"}},
	}}
	var counts OverlapCounts
	f.Overlap = counts.record(f, nil)
	if !slices.Contains(f.Overlap.Disagreements, "exposure") || Rank(f).Level != "High" {
		t.Fatal(f)
	}
	f.Evidence[0].Context.KEV = "listed"
	if Rank(f).Level != "Urgent" {
		t.Fatal("KEV")
	}
	f.Decision = &Decision{Verdict: "false_positive"}
	if Rank(f).Level != "Reviewed" || len(sharedChanges([]Instance{f})) != 0 {
		t.Fatal("decision bypass")
	}
}

func BenchmarkCoordination(b *testing.B) {
	data := sample(b, "coordination")
	b.ReportAllocs()
	for b.Loop() {
		readSample(b, data, "")
	}
}
