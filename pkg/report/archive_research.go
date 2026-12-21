package report

import (
	"strings"
	"time"
)

// ArchiveMatches is restricted to an authenticated native OCI inventory.
// The caller verifies the job origin. Never infer a distribution or source
// package from an unqualified binary name, or turn leads into scan results.
func (r *Research) ArchiveMatches(p *Portfolio, now time.Time) ([]InventoryMatch, error) {
	if r == nil || p == nil || now.Before(r.Retrieved) || !now.Before(r.Expires) || len(p.Inventories) != 1 || len(p.Coverage) != 4 || p.Captured.After(now) {
		return nil, errResearch
	}
	inv := p.Inventories[0]
	first := p.Coverage[0]
	if inv.Manifest != first.Asset || inv.Digest != inv.packageDigest() || len(inv.Packages) > 2000 {
		return nil, errResearch
	}
	for _, c := range p.Coverage {
		if c.App != first.App || c.Asset != first.Asset || c.Kind != "oci_image" || c.Status != "unavailable" {
			return nil, errResearch
		}
	}
	var out []InventoryMatch
	seen := map[Software]bool{}
	for _, pkg := range inv.Packages {
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		family := map[string]string{"python": "pypi", "npm": "npm", "golang": "golang"}[pkg.Type]
		if family == "" {
			continue
		}
		v := pkg.Version
		if family == "golang" {
			v = strings.TrimPrefix(v, "v")
		}
		for _, hit := range r.packages[advisoryPURL(family, pkg.Name)+"@"+v] {
			if hit.note.Name != pkg.Name || hit.note.Version != v {
				continue
			}
			if len(out) >= 4096 {
				return nil, errResearch
			}
			f := Instance{Identity: Identity{App: first.App, Asset: first.Asset, Kind: first.Kind, Advisory: hit.id, Component: pkg.Type + ":" + pkg.Name + ":" + pkg.Version, Installed: pkg.Version}, Risk: Priority{Level: "Review"}}
			tmp := Portfolio{Research: r}
			tmp.researchFor(&f, now)
			out = append(out, InventoryMatch{f.Identity, f.Risk.Level, hit.note})
		}
	}
	return out, nil
}
