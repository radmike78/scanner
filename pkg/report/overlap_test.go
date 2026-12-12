package report

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestPortfolioOverlap(t *testing.T) {
	raw := sample(t, "portfolio")
	p := readSample(t, raw, "")
	if p.Overlap != (OverlapCounts{One: 2, Two: 2, Disagreements: 1}) || p.Findings[0].Overlap.Expected != 4 || p.Findings[0].Overlap.Complete != 3 || p.Findings[0].Overlap.CompleteReporting != 2 || len(p.Findings[0].Overlap.SharedLineages) != 0 {
		t.Fatal(p.Overlap, p.Findings[0])
	}
	var s snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	a := &s.Assets[0]
	a.Expected = a.Expected[:3]
	a.Runs = a.Runs[:3]
	x := a.Runs[0].Observations[0]
	x.Impact = "Delayed payouts"
	x.Priority = "Schedule"
	x.Rationale = "Planned replacement"
	x.Disposition = "affected"
	a.Runs[0].Observations = []Observation{x, x}
	a.Runs[0].Lineage = "vendor-demo"
	x.Disposition = "not_affected"
	x.Severity = "LOW"
	x.Priority = "Review"
	a.Runs[1].Observations = []Observation{x}
	a.Runs[2].Observations = []Observation{x}
	read := func() *Portfolio {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return readSample(t, b, "Billing")
	}
	p = read()
	o := p.Findings[0].Overlap
	if p.Overlap.More != 1 || p.Overlap.AllReported != 1 || len(o.SharedLineages) != 0 || !o.AllReported || !slices.Equal(o.Disagreements, []string{"affectedness", "severity", "priority"}) || p.Findings[0].Proposal != "" {
		t.Fatal(o)
	}
	a.Runs[2].Lineage = "vendor-demo"
	a.Runs[2].Status = "failed"
	p = read()
	o = p.Findings[0].Overlap
	if o.AllReported || o.CompleteReporting != 2 || !slices.Equal(o.SharedLineages, []string{"vendor-demo"}) || p.Totals.Gaps != 1 || len(p.Findings[0].Evidence) != 4 {
		t.Fatal(o)
	}
	for _, format := range []string{"html", "csv", "json"} {
		out := export(t, p, format)
		for _, v := range []string{"affectedness", "vendor-demo", "Delayed payouts", "Planned replacement", "failed"} {
			if !strings.Contains(out, v) {
				t.Error(format, v)
			}
		}
	}
	a.Runs[0].Observations[0].Rationale = ""
	b, _ := json.Marshal(s)
	if _, err := ReadPortfolio(bytes.NewReader(b), false, ""); err == nil {
		t.Fatal("unexplained priority accepted")
	}
}
