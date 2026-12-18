package main

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/report"
)

// Saved observations, never a current verdict. A tag, repository name,
// component name or file SBOM digest cannot establish an image match.
type imageRecord struct {
	Job         string    `json:"job"`
	Snapshot    string    `json:"snapshot"`
	Origin      string    `json:"origin"`
	Profile     string    `json:"profile,omitempty"`
	Captured    time.Time `json:"captured"`
	Application string    `json:"application"`
	Manifest    string    `json:"manifest"`
	Platform    string    `json:"platform,omitempty"`
	Conflict    bool      `json:"platform_conflict,omitempty"`
	Example     bool      `json:"example,omitempty"`
	Inventory   bool      `json:"inventory_only"`
	Engines     []string  `json:"engines"`
	Complete    int       `json:"complete"`
	Instances   int       `json:"instances"`
	CVEs        []string  `json:"cves"`
	KEV         []string  `json:"kev"`
	Disputes    int       `json:"disputes"`
	Priority    string    `json:"priority"`
}

var manifestID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func (r *imageRecord) bindPlatform(value string) {
	if value == "" {
		return
	}
	if r.Platform != "" && r.Platform != value {
		r.Conflict = true
		return
	}
	r.Platform = value
}

func imageRecords(j entry, p *report.Portfolio) []*imageRecord {
	var out []*imageRecord
	byID := map[string]*imageRecord{}
	// Portfolio validation guarantees unique asset IDs inside a snapshot.
	for _, c := range p.Coverage {
		if (c.Kind != "container" && c.Kind != "oci_image") || !manifestID.MatchString(c.Asset) {
			continue
		}
		row := byID[c.Asset]
		if row == nil {
			row = &imageRecord{Job: j.ID, Snapshot: p.Digest, Origin: origin(j.Revision), Profile: j.Profile, Captured: p.Captured, Application: c.App, Manifest: c.Asset}
			byID[c.Asset] = row
			out = append(out, row)
		}
		// Only a warning. Absence of this label never establishes authenticity.
		if strings.Contains(strings.ToLower(c.Feed+" "+c.Lineage), "synthetic") {
			row.Example = true
		}
		row.Engines = append(row.Engines, c.Engine)
		if c.Status == "complete" {
			row.Complete++
		}
		if c.Image != nil {
			row.bindPlatform(c.Image.Platform)
		}
	}
	for _, inv := range p.Inventories {
		if r := byID[inv.Manifest]; r != nil {
			r.Inventory = true
			r.bindPlatform(inv.Platform)
		}
	}
	level := map[string]int{"Reviewed": 1, "Routine": 2, "Review": 3, "High": 4, "Urgent": 5}
	for _, f := range p.Findings {
		r := byID[f.Asset]
		if r == nil {
			continue
		}
		r.Instances++
		if level[f.Risk.Level] > level[r.Priority] {
			r.Priority = f.Risk.Level
		}
		if f.Conflict || len(f.Overlap.Disagreements) > 0 {
			r.Disputes++
		}
		cve := cveID.MatchString(f.Advisory)
		if cve {
			r.CVEs = append(r.CVEs, f.Advisory)
		}
		for _, e := range f.Evidence {
			if e.Package != nil {
				r.bindPlatform(e.Package.Platform)
			}
			if cve && e.Context != nil && e.Context.KEV == "listed" {
				r.KEV = append(r.KEV, f.Advisory)
			}
		}
	}
	for _, r := range out {
		slices.Sort(r.CVEs)
		r.CVEs = slices.Compact(r.CVEs)
		slices.Sort(r.KEV)
		r.KEV = slices.Compact(r.KEV)
	}
	return out
}

// Use the same tenant, evidence replay, and resource limits as the report
// workspace. Never return an apparently complete index after a replay failure.
func (s *localService) imageHistory(w http.ResponseWriter, r *http.Request) {
	if role := r.Header.Get("X-Local-Role"); role != "analyst" || !console.LocalReviewer(role, r.Header.Get("X-Local-Key")) {
		http.Error(w, "Analyst key required", 403)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Workspace busy", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	jobs, err := s.history(ctx)
	if err != nil || len(jobs) > maxJobs {
		http.Error(w, "Assessment history unavailable", 503)
		return
	}
	rows := []*imageRecord{}
	size := 2
	for _, j := range jobs {
		if j.Captured == nil {
			continue
		}
		_, p, e := s.db.Evidence(ctx, j.ID)
		if e != nil || ctx.Err() != nil {
			http.Error(w, "Image evidence could not be verified. Open History to check individual jobs.", 409)
			return
		}
		for _, row := range imageRecords(j, p) {
			b, e := json.Marshal(row)
			size += len(b) + 1
			if e != nil || size > 4<<20 || len(rows) >= 4096 {
				http.Error(w, "Open individual reports in History. Image summary limit reached.", 413)
				return
			}
			rows = append(rows, row)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, 200, rows)
}
