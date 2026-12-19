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
