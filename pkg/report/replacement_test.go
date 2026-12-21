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

func TestCorroboratedRangeVeto(t *testing.T) {
	const id = "CVE-2099-90001"
	const gh = `[{"ghsa_id":"GHSA-2222-3333-4444","cve_id":"CVE-2099-90001","type":"reviewed","updated_at":"2025-01-01T00:00:00Z","vulnerabilities":[{"package":{"name":"demo","ecosystem":"pip"},"vulnerable_version_range":">= 1.0.0, < 1.2.0","first_patched_version":"1.2.0"}]}]`
	const osv = `{"id":"GHSA-2222-3333-4444","modified":"2025-01-01T00:00:00Z","published":"2025-01-01T00:00:00Z","aliases":["CVE-2099-90001"],"affected":[{"package":{"ecosystem":"PyPI","name":"demo","purl":"pkg:pypi/demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}],"versions":["1.0.1"]}]}`
	now := time.Now()
	for _, confirm := range []bool{true, false} {
		assertion := gh
		if !confirm {
			assertion = strings.ReplaceAll(gh, "1.2.0", "1.3.0")
		}
		r := Record{}
		idx := Research{Retrieved: now, Expires: now.Add(time.Hour)}
		if !r.addPackages(id, nil, []byte(assertion), [][]byte{[]byte(osv)}, now) || !idx.indexPackages(id, r) {
			t.Fatal("invalid test source")
		}
		for _, v := range []string{"0.9.9", "1.0.0", "1.0.1", "1.1.9", "1.2.0", "1.2.1", "1.1.9b1"} {
			got := idx.ComparePins("pypi", map[string][2]string{"Demo": {"1.1.8", v}}, now)[0]
			hold := v == "1.0.1" || confirm && (v == "1.0.0" || v == "1.1.9")
			if (len(got.Conflicts) > 0) != hold || len(got.Affected) != 0 || len(got.Conflicts) > 1 {
				t.Fatalf("%v %+v", confirm, got)
			}
		}
	}
}
