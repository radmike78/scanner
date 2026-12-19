package automation

import (
	"slices"

	"github.com/radmike78/scanner/pkg/report"
)

// Matched counts exact coordinates, not attack coverage or scanner accuracy.
type inventoryCheck struct {
	Phase    string             `json:"phase"`
	Coverage report.RunCoverage `json:"coverage"`
	Expected int                `json:"syft_coordinates"`
	Matched  int                `json:"matched_coordinates"`
}

type packageVersion struct{ key, version string }

func coordinates(in trialInventory) map[packageVersion]int {
	out := map[packageVersion]int{}
	for k, count := range in {
		out[packageVersion{k.Package, k.Version}] += count
	}
	return out
}

// Each scanner may cover a different subset. Every reported item must match
// Syft unambiguously. Require every planned replacement and normalize only
// those versions back to baseline for a same-engine three-way comparison.
func reconcileInventory(items map[string]report.Software, expected map[packageVersion]int, delta map[string][]string, stage int) (map[report.Software]bool, error) {
	if len(items) == 0 || len(delta) == 0 || stage < 0 || stage > 1 {
		return nil, badTrial
	}
	normalized := map[report.Software]bool{}
	seen := map[string]bool{}
	for _, pkg := range items {
		key := pkg.Type + ":" + pkg.Name
		if expected[packageVersion{key, pkg.Version}] != 1 {
			return nil, badTrial
		}
		if versions, ok := delta[key]; ok {
			if seen[key] || len(versions) != 2 || pkg.Version != versions[stage] {
				return nil, badTrial
			}
			pkg.Version = versions[0]
			seen[key] = true
		}
		if normalized[pkg] {
			return nil, badTrial
		}
		normalized[pkg] = true
	}
	if len(seen) != len(delta) {
		return nil, badTrial
	}
	return normalized, nil
}

// Resolve opaque local component IDs only in the inventory of the engine
// that made the observation. Never join on a name or ID alone.
func scopedClaims(p *report.Portfolio, sources map[string]map[string]report.Software) (*report.Portfolio, error) {
	out := &report.Portfolio{Findings: slices.Clone(p.Findings)}
	for i := range out.Findings {
		f := &out.Findings[i]
		var ref report.Software
		if len(f.Evidence) == 0 {
			return nil, badTrial
		}
		for j, ev := range f.Evidence {
			item, ok := sources[ev.Engine][f.Component]
			if !ok || f.Installed != item.Version || j > 0 && item != ref {
				return nil, badTrial
			}
			ref = item
		}
		f.Component = ref.Type + ":" + ref.Name
	}
	return out, nil
}

func missingCoordinates(sources map[string]map[string]report.Software, expected map[packageVersion]int) int {
	seen := map[packageVersion]bool{}
	for _, items := range sources {
		for _, item := range items {
			seen[packageVersion{item.Type + ":" + item.Name, item.Version}] = true
		}
	}
	missing := 0
	for k := range expected {
		if !seen[k] {
			missing++
		}
	}
	return missing
}
