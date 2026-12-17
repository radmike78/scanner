package report

import (
	"bytes"
	"encoding/json/v2"
	"slices"
	"testing"
)

func TestSelectedSavedReports(t *testing.T) {
	var d resultDocument
	if err := json.Unmarshal(sample(t, "results"), &d); err != nil {
		t.Fatal(err)
	}
	d.Assets = d.Assets[:1]
	runs := d.Assets[0].Runs
	if len(runs) != 4 {
		t.Fatal("expected all four sources")
	}
	for mask := 1; mask < 16; mask++ {
		var names []string
		d.Assets[0].Runs = nil
		for i, r := range runs {
			if mask&(1<<i) != 0 {
				names = append(names, r.Engine)
				d.Assets[0].Runs = append(d.Assets[0].Runs, r)
			}
		}
		reverse := slices.Clone(names)
		slices.Reverse(reverse)
		scope, err := SelectScanners(reverse)
		if err != nil {
			t.Fatal(mask, err)
		}
		reverse[0] = "modified"
		for _, missing := range []int{0, 1} {
			d.Assets[0].Runs = d.Assets[0].Runs[:len(names)-missing]
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			gaps, err := scope.ImportResults(bytes.NewReader(raw), &out)
			if err != nil || gaps != missing {
				t.Fatal(mask, missing, gaps, err)
			}
			p := readSample(t, out.Bytes(), "")
			if p.Totals.Gaps != missing || len(p.Coverage) != len(names) {
				t.Fatal(mask, p.Totals)
			}
			sorted := slices.Clone(names)
			slices.Sort(sorted)
			for i, r := range p.Coverage {
				want := "complete"
				if missing == 1 && r.Engine == names[len(names)-1] {
					want = "missing"
				}
				if r.Engine != sorted[i] || r.Status != want {
					t.Fatal(mask, r)
				}
			}
			for _, f := range p.Findings {
				o := f.Overlap
				if o.Expected != len(names) || o.Complete != len(names)-missing || o.AllReported != (len(names) > 1 && o.CompleteReporting == len(names)) {
					t.Fatal(mask, o)
				}
			}
		}
	}
}

func TestResultScopeBoundary(t *testing.T) {
	for _, names := range [][]string{nil, {""}, {"trivy", "trivy"}, {"clair", "other"}, {"TRIVY"}, {"krino", "trivy", "grype", "clair", "x"}} {
		if _, err := SelectScanners(names); err == nil {
			t.Fatal(names)
		}
	}
	scope, err := SelectScanners([]string{"trivy"})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := scope.ImportResults(bytes.NewReader(sample(t, "results")), &out); err == nil || out.Len() != 0 {
		t.Fatal("unexpected reports silently dropped")
	}
	id, at, docs := reportSet(t)
	if _, err := scope.ImportFiles(id, "Checkout", at, docs, &out); err == nil || out.Len() != 0 {
		t.Fatal("unexpected external evidence dropped")
	}
	for _, name := range []string{"krino", "grype", "clair"} {
		delete(docs, name)
	}
	if n, err := scope.ImportFiles(id, "Checkout", at, docs, &out); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	p := readSample(t, out.Bytes(), "")
	if len(p.Coverage) != 1 || p.Coverage[0].Status != "partial" || p.Coverage[0].SourceHash == "" {
		t.Fatal(p.Coverage)
	}
}
