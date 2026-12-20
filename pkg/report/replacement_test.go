package report

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReplacementAcrossResearch(t *testing.T) {
	for _, tc := range []struct {
		kind, name, version string
		blocked             bool
	}{
		{"pypi", "Widget", "1.1.0", true}, {"npm", "widget", "1.1.0", false}, {"pypi", "widget", "1.1.1", false},
	} {
		x := reviewedPin(t)
		index := &Research{Retrieved: x.now.Add(-time.Hour), Expires: x.now.Add(time.Hour)}
		k := coordinate{tc.kind, tc.name, tc.version}
		for _, id := range []string{"CVE-2099-90003", "CVE-2099-90002"} {
			if !index.indexPackages(id, Record{vendor: &vendorIndex{upstream: map[coordinate]PackageAssessment{k: {State: "listed affected"}}}}) {
				t.Fatal(id)
			}
		}
		x.p.AttachResearch(index, x.now)
		if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
			t.Fatal(err)
		}
		o := x.p.Findings[0].Response
		if len(x.p.Findings) != 1 || len(x.p.Research.Records) != 0 || o.Replacement == nil || o.Replacement.Version != "1.1.0" {
			t.Fatal(o)
		}
		if tc.blocked {
			if o.Explanation.Next != o.Hold || o.Correction.Edit != nil || o.Correction.Target != "" || x.p.Workload.Python != nil || !strings.Contains(o.Hold, "CVE-2099-90002") || !slices.Equal(o.Replacement.Conflicts, []string{"CVE-2099-90002", "CVE-2099-90003"}) {
				t.Fatal(o)
			}
		} else if o.Correction.Edit == nil || o.Replacement.Total != 0 {
			t.Fatal(o)
		}
		if x.p.replacement(&x.p.Findings[0], index.Expires) != nil {
			t.Fatal("expired correlation")
		}
	}
}

func TestHistoricalReplacementIsNotSupport(t *testing.T) {
	idx := &Research{Expires: time.Now().Add(time.Hour)}
	idx.indexReplacement(coordinate{"pypi", "Example_Name", "1.2.3"}, "CVE-2099-90009")
	f := Instance{Identity: Identity{Component: "python:example.name:1.2.2", Installed: "1.2.2"}, Response: &Response{PackageMatch: &PackageAssessment{Name: "example.name", State: "listed affected", Boundary: "1.2.3"}}}
	p := Portfolio{Research: idx}
	c := p.replacement(&f, time.Now())
	if c == nil || c.Basis != "Historical fix boundary" || c.Total != 1 {
		t.Fatal(c)
	}
	f.Package = &PackageScope{Ecosystem: "deb"}
	if p.replacement(&f, time.Now()) != nil {
		t.Fatal("upstream replaced distribution evidence")
	}
}

func TestProjectConflicts(t *testing.T) {
	now := time.Now()
	r := &Research{Retrieved: now, Expires: now.Add(time.Hour)}
	r.indexReplacement(coordinate{"pypi", "alpha-lib", "1.0.0"}, "original")
	r.indexReplacement(coordinate{"pypi", "alpha-lib", "1.0.1"}, "other")
	pins := map[string][2]string{"Alpha_Lib": {"1.0.0", "1.0.1"}}
	got := r.ComparePins("pypi", pins, now)
	if len(got) != 1 || got[0].Affected[0] != "original" || got[0].Conflicts[0] != "other" || len(r.ComparePins("maven", pins, now)[0].Affected) != 0 || r.ComparePins("pypi", pins, r.Expires) != nil {
		t.Fatal(got)
	}
}
