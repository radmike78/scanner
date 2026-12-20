package main

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

// Saved observations, never a current verdict. A tag, repository name,
// component name or file SBOM digest cannot establish an image match.
type imageRecord struct {
	Research     *imageResearch       `json:"research,omitempty"`
	Links        []platform.ImageLink `json:"links,omitempty"`
	Observations int                  `json:"observations"`
	Urgent       int                  `json:"urgent"`
	Advisories   []string             `json:"advisories"`
	Job          string               `json:"job"`
	Snapshot     string               `json:"snapshot"`
	Origin       string               `json:"origin"`
	Profile      string               `json:"profile,omitempty"`
	Expires      *time.Time           `json:"approval_expires,omitempty"`
	Captured     time.Time            `json:"captured"`
	Application  string               `json:"application"`
	Manifest     string               `json:"manifest"`
	Platform     string               `json:"platform,omitempty"`
	Conflict     bool                 `json:"platform_conflict,omitempty"`
	Example      bool                 `json:"example,omitempty"`
	Inventory    bool                 `json:"inventory_only"`
	Engines      []string             `json:"engines"`
	Complete     int                  `json:"complete"`
	Instances    int                  `json:"instances"`
	CVEs         []string             `json:"cves"`
	KEV          []string             `json:"kev"`
	Disputes     int                  `json:"disputes"`
	Priority     string               `json:"priority"`
}

// Scanner claims remain in imageRecord.KEV. A public catalog lookup is
// separate evidence and can only cover observed CVEs in this one image.
type imageResearch struct {
	Revision  string                 `json:"sha256"`
	Retrieved time.Time              `json:"retrieved"`
	Expires   time.Time              `json:"expires"`
	KEV       *report.SignalRevision `json:"kev,omitempty"`
	Matched   []string               `json:"matched,omitempty"`
	Listed    []string               `json:"listed,omitempty"`
}

func (r *imageRecord) correlate(index *report.Research, now time.Time) {
	r.Research = nil
	if index == nil || len(r.CVEs) == 0 || now.Before(index.Retrieved) || !now.Before(index.Expires) {
		return
	}
	result := &imageResearch{Revision: index.Digest, Retrieved: index.Retrieved, Expires: index.Expires, KEV: index.KEV}
	for _, id := range r.CVEs {
		rec, ok := index.Records[id]
		if !ok {
			continue
		}
		result.Matched = append(result.Matched, id)
		if index.KEV != nil && rec.Listed {
			result.Listed = append(result.Listed, id)
		}
	}
	r.Research = result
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
		// A browser import cannot choose the internal worker revision.
		if j.Revision == platform.SavedRevision(policy("offline-packages")) {
			platformName, _, ok := strings.Cut(c.Lineage, " ")
			if ok {
				row.bindPlatform(platformName)
				_, expires, _ := strings.Cut(c.Lineage, " expires=")
				until, err := time.Parse(time.RFC3339, expires)
				if err != nil || row.Expires != nil && !row.Expires.Equal(until) {
					row.Conflict = true
				}
				row.Expires = &until
			}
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
		r.Advisories = append(r.Advisories, f.Advisory)
		r.Observations += len(f.Evidence)
		if f.Risk.Level == "Urgent" {
			r.Urgent++
		}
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
		slices.Sort(r.Advisories)
		r.Advisories = slices.Compact(r.Advisories)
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
	rows, status, problem := s.reviewImages(ctx)
	if problem != "" {
		http.Error(w, problem, status)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	send(w, 200, rows)
}

// Shared by the analyst-only registry and running inventory handlers.
func (s *localService) reviewImages(ctx context.Context) ([]*imageRecord, int, string) {
	jobs, err := s.history(ctx)
	if err != nil || len(jobs) > maxJobs {
		return nil, 503, "Assessment history unavailable"
	}
	links, err := s.db.ImageLinks(ctx)
	if err != nil {
		return nil, 503, "Cannot confirm registry scope"
	}
	rows := []*imageRecord{}
	size := 2
	now := time.Now().UTC()
	index, _ := s.research.Load(ctx, s.db, s.contextRoot, now, true)
	for _, j := range jobs {
		if j.Captured == nil {
			continue
		}
		_, p, e := s.db.Evidence(ctx, j.ID)
		if e != nil || ctx.Err() != nil {
			return nil, 409, "Image evidence could not be verified. Open History to check individual jobs."
		}
		if j.Revision == platform.SavedRevision(policy("offline-packages")) {
			p.UseOfflineCoverage()
		}
		if index != nil {
			p.AttachResearch(index, now)
			p.ExplainAt(now)
		}
		for _, row := range imageRecords(j, p) {
			row.correlate(p.Research, now)
			for _, l := range links[j.ID] {
				if l.Snapshot != row.Snapshot || l.Profile != row.Profile || l.Image.Digest != row.Manifest || row.Conflict || row.Platform != "" && row.Platform != l.Image.Platform {
					return nil, 409, "Inconsistent registry association"
				}
				row.Links = append(row.Links, l)
			}
			b, e := json.Marshal(row)
			size += len(b) + 1
			if e != nil || size > 4<<20 || len(rows) >= 4096 {
				return nil, 413, "Open individual reports in History. Image summary limit reached."
			}
			rows = append(rows, row)
		}
	}
	return rows, 200, ""
}

func (s *localService) bindImage(w http.ResponseWriter, r *http.Request) {
	role := r.Header.Get("X-Local-Role")
	if role != "analyst" || !console.LocalReviewer(role, r.Header.Get("X-Local-Key")) {
		http.Error(w, "Analyst required", 403)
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
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var link platform.ImageLink
	if e != nil || jsonv2.Unmarshal(b, &link, jsonv2.RejectUnknownMembers(true)) != nil || !jobID.MatchString(link.Job) {
		http.Error(w, "Invalid association", 422)
		return
	}
	id, e := s.db.MapReport(ctx, link)
	if e != nil {
		http.Error(w, "Cannot associate. Check latest capture, access, profile, single image scope and existing links.", 409)
		return
	}
	send(w, 201, id)
}

// The original tenant report is independently accessible. A registry link
// requires current authority as well, including on reload and export.
func (s *localService) linked(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		role := r.Header.Get("X-Local-Role")
		job, id := r.PathValue("job"), r.PathValue("link")
		if role != "analyst" || !console.LocalReviewer(role, r.Header.Get("X-Local-Key")) || !jobID.MatchString(id) || !jobID.MatchString(job) {
			http.Error(w, "Registry view unavailable", 403)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		links, err := s.db.ImageLinks(ctx)
		if err == nil {
			for _, l := range links[job] {
				if l.ID == id && time.Now().Before(l.Due) {
					w.Header().Set("Cache-Control", "no-store")
					next(w, r.WithContext(withImage(ctx, l)))
					return
				}
			}
		}
		http.Error(w, "Registry view expired or unavailable", 403)
	}
}
