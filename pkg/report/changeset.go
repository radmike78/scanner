package report

import (
	"maps"
	"slices"

	"github.com/radmike78/scanner/pkg/plan"
)

// A single signed workload review covers one deployment only. A shared
// digest in another workload cannot contribute proposals or gain approval.
type FileRepair struct {
	Input      plan.SourceInput `json:"input"`
	Advisories []string         `json:"advisories"`
	Campaigns  []string         `json:"campaign_ids"`
	Candidate  *plan.ChangeSet  `json:"candidate,omitempty"`
	Hold       string           `json:"hold,omitempty"`
}

func (p *Portfolio) groupFileRepairs(inputs map[string][]byte) {
	type group struct {
		FileRepair
		edits           []plan.Edit
		ids, advisories map[string]bool
		blocked         bool
	}
	campaigns := map[int]string{}
	for _, c := range p.Campaigns {
		for _, i := range c.Findings {
			campaigns[i] = c.ID
		}
	}
	groups := map[string]*group{}
	for i := range p.Findings {
		f := &p.Findings[i]
		o := f.Response
		if o == nil || o.Review == nil || o.Review.Support == nil || o.Review.Support.Input == nil {
			continue
		}
		src := *o.Review.Support.Input
		g := groups[src.SHA256]
		if g == nil {
			g = &group{FileRepair: FileRepair{Input: src}, ids: map[string]bool{}, advisories: map[string]bool{}}
			groups[src.SHA256] = g
		}
		g.advisories[f.Advisory] = true
		if id := campaigns[i]; id != "" {
			g.ids[id] = true
		} else {
			g.blocked = true
		}
		if g.Input != src || o.Hold != "" || o.Correction == nil || o.Correction.Edit == nil {
			g.blocked = true
			continue
		}
		g.edits = append(g.edits, *o.Correction.Edit)
	}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		g := groups[key]
		g.Advisories = slices.Sorted(maps.Keys(g.advisories))
		g.Campaigns = slices.Sorted(maps.Keys(g.ids))
		if !g.blocked {
			g.Candidate = g.Input.Combine(inputs[key], g.edits)
		}
		if g.Candidate == nil {
			g.Hold = "No combined edit. At least one linked change is held, ambiguous or outside the supported file format. Do not apply a partial preview."
		}
		p.Workload.Files = append(p.Workload.Files, g.FileRepair)
	}
}

// Keep the individual reviews available for audit but never present a
// subset as an application candidate when one of the source edits is held.
func (p *Portfolio) coordinatePython(inputs map[string][]byte) {
	var changes []plan.ChangeSet
	w := p.Workload
	for _, f := range w.Files {
		switch f.Input.Name {
		case "requirements.txt", "requirements.in", "requirements.lock":
			if f.Candidate == nil || f.Input.Name == "requirements.lock" {
				w.PythonHold = "A direct edit is unavailable or the reviewed input is a generated lock. Retain the original and resolve all direct pins together."
				return
			}
			changes = append(changes, *f.Candidate)
		}
	}
	if len(changes) == 0 {
		return
	}
	w.Python, _ = plan.CoordinatePython(inputs, changes)
	if w.Python != nil {
		targets := map[string]string{}
		for i := range p.Findings {
			f := &p.Findings[i]
			c := f.Response.Correction
			if c == nil || c.Ecosystem != "pypi" || c.Edit == nil {
				continue
			}
			key := "python:" + plan.PythonName(c.Package)
			// The existing trial contract supports one target per dependency.
			if v, ok := targets[key]; ok && v != f.Advisory {
				return
			}
			targets[key] = f.Advisory
		}
		w.RepairDigest = w.Python.RepairDigest(w.Scope.Tenant, w.Scope.Platform, w.Scope.Manifest, targets)
	} else {
		w.PythonHold = "The reviewed files contain incompatible or unsupported package declarations. Do not apply the individual edits separately."
	}
}
