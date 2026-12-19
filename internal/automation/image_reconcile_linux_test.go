package automation

import (
	"maps"
	"testing"

	"github.com/radmike78/scanner/pkg/report"
)

func TestIndependentPackageEvidence(t *testing.T) {
	old := report.Software{Type: "python", Name: "certifi", Version: "2024.6.2"}
	next := old
	next.Version = "2026.11.20"
	lib := report.Software{Type: "apk", Name: "lib", Version: "1"}
	delta := map[string][]string{"python:certifi": {old.Version, next.Version}}
	inventory := func(item report.Software) map[packageVersion]int {
		return coordinates(trialInventory{{"python:certifi", item.Version, "license"}: 1, {"apk:lib", "1", "license"}: 1})
	}
	before := inventory(old)
	after := inventory(next)
	base := map[string]report.Software{"x": old, "y": lib}
	candidate := map[string]report.Software{"new": next, "other": lib}
	a, err := reconcileInventory(base, before, delta, 0)
	b, e := reconcileInventory(candidate, after, delta, 1)
	if err != nil || e != nil || !maps.Equal(a, b) {
		t.Fatal("approved change must preserve the remaining inventory")
	}
	for label, items := range map[string]map[string]report.Software{
		"missing target": {"y": lib}, "still installed": base, "duplicate": {"x": next, "z": next}, "missing inventory": nil,
		"wrong ecosystem":       {"x": {Type: "npm", Name: next.Name, Version: next.Version}},
		"unexpected dependency": {"x": next, "y": {Type: "apk", Name: "other", Version: "2"}},
	} {
		t.Run(label, func(t *testing.T) {
			if _, err := reconcileInventory(items, after, delta, 1); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	before[packageVersion{"python:certifi", old.Version}] = 2
	if _, err := reconcileInventory(base, before, delta, 0); err == nil {
		t.Fatal("ambiguous Syft identity")
	}
	restored, e := reconcileInventory(map[string]report.Software{"x": old}, inventory(old), delta, 0)
	if e != nil || maps.Equal(a, restored) {
		t.Fatal("recovery drift hidden")
	}
	sources := map[string]map[string]report.Software{"krino": {"x": old}}
	if missingCoordinates(sources, inventory(old)) != 1 {
		t.Fatal("uncovered dependency hidden")
	}
	sources["trivy"] = base
	if missingCoordinates(sources, inventory(old)) != 0 {
		t.Fatal("overlap counted twice")
	}
}
func TestIndependentClaimIdentity(t *testing.T) {
	x := report.Software{Type: "deb", Name: "app", Version: "2"}
	p := &report.Portfolio{Findings: []report.Instance{{Identity: report.Identity{Component: "os/app", Installed: "2"}, Evidence: []report.Evidence{{Engine: "krino"}, {Engine: "grype"}}}}}
	sources := map[string]map[string]report.Software{"krino": {"os/app": x}, "grype": {"os/app": x}}
	checked, e := scopedClaims(p, sources)
	if e != nil || checked.Findings[0].Component != "deb:app" || p.Findings[0].Component != "os/app" {
		t.Fatal("cannot reconcile evidence")
	}
	for _, bad := range []report.Software{{Type: "deb", Name: "app", Version: "1"}, {Type: "rpm", Name: "app", Version: "2"}, {Type: "deb", Name: "lib", Version: "2"}} {
		sources["grype"]["os/app"] = bad
		if _, e := scopedClaims(p, sources); e == nil {
			t.Fatal("substitution")
		}
	}
	delete(sources, "grype")
	if _, e := scopedClaims(p, sources); e == nil {
		t.Fatal("borrowed identity")
	}
}
