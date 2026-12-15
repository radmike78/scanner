package report

import (
	"cmp"
	"errors"
	"maps"
	"slices"
)

// Prerequisites are operator-declared review dependencies, never execution instructions.
type ReviewStep struct {
	Asset    string   `json:"asset"`
	App      string   `json:"application"`
	Wave     int      `json:"wave"`
	Requires []string `json:"requires"`
}

// An application filter must not disclose the names of external dependencies.
// Omit the order entirely on a scoped export, since it could be misleading.
func (s *snapshot) reviewOrder() ([]ReviewStep, error) {
	byID := map[string]workload{}
	declared := false
	for _, w := range s.Assets {
		byID[w.ID] = w
		declared = declared || len(w.Requires) > 0
	}
	if !declared {
		return nil, nil
	}
	invalid := errors.New("expected at most 32 unique review prerequisites per asset with no missing assets or cycles")
	waves := map[string]int{}
	var visit func(string) int
	visit = func(id string) int {
		if wave, ok := waves[id]; ok {
			return wave
		}
		w, ok := byID[id]
		if !ok || len(w.Requires) > 32 {
			return 0
		}
		waves[id] = 0
		wave := 1
		seen := map[string]bool{}
		for _, dep := range w.Requires {
			n := visit(dep)
			if seen[dep] || n == 0 {
				return 0
			}
			seen[dep] = true
			wave = max(wave, n+1)
		}
		waves[id] = wave
		return wave
	}
	var steps []ReviewStep
	for _, w := range s.Assets {
		wave := visit(w.ID)
		if wave == 0 {
			return nil, invalid
		}
		deps := slices.Clone(w.Requires)
		slices.Sort(deps)
		steps = append(steps, ReviewStep{w.ID, w.App, wave, deps})
	}
	slices.SortFunc(steps, func(a, b ReviewStep) int {
		return cmp.Or(cmp.Compare(a.Wave, b.Wave), cmp.Compare(a.App, b.App), cmp.Compare(a.Asset, b.Asset))
	})
	return steps, nil
}

type SharedChange struct {
	Package      PackageScope `json:"package_scope"`
	Change       string       `json:"change"`
	Component    string       `json:"component"`
	Installed    string       `json:"installed"`
	Applications []string     `json:"applications"`
	Advisories   []string     `json:"advisories"`
	Assets       int          `json:"assets"`
	Instances    int          `json:"instances"`
	Urgent       int          `json:"urgent"`
}

// Match exact component identity, installed version and proposed change. Partial
// runs may support triage but cannot be the basis for a coordinated change.
func sharedChanges(findings []Instance) []SharedChange {
	type key struct {
		scope                        PackageScope
		change, component, installed string
	}
	type group struct {
		apps, advisories, assets map[string]bool
		count, urgent            int
	}
	groups := map[key]*group{}
	for _, f := range findings {
		if f.Package == nil || f.Intelligence.Incident || f.Intelligence.Confidence == "conflicting" || f.Proposal == "" || f.Decision != nil || len(f.Overlap.Disagreements) > 0 || f.Overlap.Complete != f.Overlap.Expected {
			continue
		}
		k := key{*f.Package, f.Proposal, f.Component, f.Installed}
		g := groups[k]
		if g == nil {
			g = &group{apps: map[string]bool{}, assets: map[string]bool{}, advisories: map[string]bool{}}
			groups[k] = g
		}
		g.apps[f.App], g.advisories[f.Advisory], g.assets[f.Asset] = true, true, true
		g.count++
		if f.Risk.Level == "Urgent" {
			g.urgent++
		}
	}
	var out []SharedChange
	for k, g := range groups {
		if len(g.apps) < 2 {
			continue
		}
		out = append(out, SharedChange{k.scope, k.change, k.component, k.installed, slices.Sorted(maps.Keys(g.apps)), slices.Sorted(maps.Keys(g.advisories)), len(g.assets), g.count, g.urgent})
	}
	slices.SortFunc(out, func(a, b SharedChange) int {
		return cmp.Or(cmp.Compare(b.Urgent, a.Urgent), cmp.Compare(b.Instances, a.Instances), cmp.Compare(len(b.Advisories), len(a.Advisories)), cmp.Compare(a.Change, b.Change), cmp.Compare(a.Component, b.Component), cmp.Compare(a.Installed, b.Installed), cmp.Compare(a.Package.Ecosystem, b.Package.Ecosystem), cmp.Compare(a.Package.Distribution, b.Package.Distribution), cmp.Compare(a.Package.Platform, b.Package.Platform), cmp.Compare(a.Package.Stream, b.Package.Stream))
	})
	return out
}
