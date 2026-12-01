package ingest

import (
	"fmt"
	"sort"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/consensus"
	"github.com/radmike78/scanner/pkg/finding"
)

// KrinoEngine describes Krino's own matcher for the consensus package.
func KrinoEngine() consensus.EngineProfile {
	return consensus.EngineProfile{
		Name:              "krino",
		ConsumesVendorVEX: true,
		Ecosystems:        []string{"deb", "apk", "npm", "python", "golang"},
		Notes:             "distro advisories through OSV (Debian, Ubuntu, Alpine) and language advisories; no NVD CPE matching, so it does not produce the backport false positive",
	}
}

// Summary describes how the engines compared.
type Summary struct {
	Engines []string `json:"engines"`
	// Reported is each engine's finding count on this asset.
	Reported map[string]int `json:"reported"`
	// Tiers counts merged findings by agreement tier.
	Tiers map[string]int `json:"tiers"`
	// OnlyOthers is findings no Krino matcher produced; of these,
	// NotInventoried were on packages Krino's inventory does not have.
	OnlyOthers     int `json:"only_others"`
	NotInventoried int `json:"not_inventoried"`
	OnlyKrino      int `json:"only_krino"`
	// FixDisagreements counts findings where engines named different fixes.
	FixDisagreements int      `json:"fix_disagreements"`
	Warnings         []string `json:"warnings,omitempty"`
}

// Reconcile merges Krino's findings on the asset with the reports' findings,
// and explains each difference it can.
func Reconcile(own []finding.Finding, reports []*Report, a *asset.Asset) ([]finding.Finding, Summary) {
	sum := Summary{Engines: []string{"krino"}, Reported: map[string]int{}, Tiers: map[string]int{}}
	engines := []consensus.EngineProfile{KrinoEngine()}
	known := map[string]consensus.EngineProfile{}
	for _, e := range consensus.DefaultEngines() {
		known[e.Name] = e
	}

	var in []consensus.EngineFinding
	var other []finding.Finding
	for _, f := range own {
		if f.Asset != a.ID {
			other = append(other, f)
			continue
		}
		in = append(in, consensus.EngineFinding{Engine: "krino", Finding: f, FirstSeen: f.FirstSeen})
		sum.Reported["krino"]++
	}
	seen := map[string]bool{"krino": true}
	for _, r := range reports {
		sum.Warnings = append(sum.Warnings, r.Warnings...)
		if r.Unmapped > 0 {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("%s: %d result(s) named no package and were not compared", r.Engine, r.Unmapped))
		}
		if !seen[r.Engine] {
			seen[r.Engine] = true
			sum.Engines = append(sum.Engines, r.Engine)
			if p, ok := known[r.Engine]; ok {
				engines = append(engines, p)
			} else {
				engines = append(engines, consensus.EngineProfile{Name: r.Engine})
			}
		}
		for _, f := range r.Findings {
			in = append(in, consensus.EngineFinding{Engine: r.Engine, Finding: f})
			sum.Reported[r.Engine]++
		}
	}

	inventory := map[string]bool{}
	for _, p := range a.Packages {
		inventory[p.ID] = true
	}
	merged := consensus.Merge(in, engines)
	for i := range merged {
		f := &merged[i]
		c := f.Consensus
		if c == nil {
			continue
		}
		krino := contains(c.Engines, "krino")
		switch {
		case !krino:
			sum.OnlyOthers++
			if f.Package != nil && !inventory[f.Package.PackageID] {
				sum.NotInventoried++
				c.Adjudication = append(c.Adjudication, fmt.Sprintf(
					"Krino's inventory has no %s %s: the other engine found it by a method Krino does not use (reading binaries, jar files or file names), so this is a difference in what was inventoried, not a disagreement about the flaw",
					f.Package.Name, f.Package.Version))
				if c.Tier == string(consensus.TierContested) {
					c.Tier = string(consensus.TierResolved)
				}
			}
		case len(c.Engines) == 1:
			sum.OnlyKrino++
		}
		if len(distinctFixes(c.Fixes)) > 1 {
			sum.FixDisagreements++
		}
		sum.Tiers[c.Tier]++
	}
	sort.Strings(sum.Engines[1:])
	return append(merged, other...), sum
}

func distinctFixes(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, v := range m {
		out[v] = true
	}
	return out
}

func contains(in []string, s string) bool {
	for _, x := range in {
		if x == s {
			return true
		}
	}
	return false
}
