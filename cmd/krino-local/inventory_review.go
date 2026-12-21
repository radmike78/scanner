package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"maps"
	"net/http"
	"os"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

// Only the administrator-controlled read-only peer mount selects the software
// authority. Reverify the signed head against this tenant and baseline on use.
func (s *localService) signedInventory(ctx context.Context, rootID string, baseline *report.Portfolio) *report.Portfolio {
	if !jobID.MatchString(rootID) || baseline == nil || len(baseline.Imports) != 1 || baseline.Imports[0].File == nil || len(baseline.Imports[0].Sources) != 3 {
		return nil
	}
	root, err := os.OpenRoot(s.contextRoot)
	if err != nil {
		return nil
	}
	defer root.Close()
	read := platform.PeerReader(root)
	pin, err := read("software.pin", 65)
	if err != nil || len(pin) != 65 || pin[64] != '\n' || !imageaudit.Pin.Match(pin[:64]) {
		return nil
	}
	pub, err := read("software.pem", 4096)
	if err != nil {
		return nil
	}
	p, err := s.db.CurrentSoftware(ctx, rootID, platform.SoftwareAuthority{Public: pub, Pin: string(pin[:64])})
	if err != nil || p.Software == nil || len(p.Imports) != 1 || p.Imports[0].File == nil || p.Imports[0].Manifest != baseline.Imports[0].Manifest ||
		!maps.Equal(p.Imports[0].Sources, baseline.Imports[0].Sources) || !p.Imports[0].File.Captured.Equal(baseline.Imports[0].File.Captured) {
		return nil
	}
	return p
}

type inventoryReview struct {
	Schema         string          `json:"schema"`
	Job            string          `json:"job"`
	Source         string          `json:"source"`
	Snapshot       string          `json:"snapshot_sha256"`
	Subject        string          `json:"subject"`
	Application    string          `json:"application"`
	Count          int             `json:"package_count"`
	Gaps           int             `json:"inventory_gaps"`
	Captured       time.Time       `json:"inventory_at"`
	At             time.Time       `json:"as_of"`
	Until          time.Time       `json:"expires"`
	Research       string          `json:"research_sha256"`
	ResearchSigner string          `json:"research_signer_sha256"`
	Approval       string          `json:"approval_sha256,omitempty"`
	ReviewJob      string          `json:"review_job,omitempty"`
	Leads          []inventoryLead `json:"leads"`
}
type inventoryLead struct {
	report.Identity
	Assessment    report.PackageAssessment `json:"assessment"`
	Priority      string                   `json:"priority"`
	MatchedBefore bool                     `json:"already_reported"`
}

func (s *localService) inventoryReview(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Local-Role") != "analyst" {
		http.Error(w, "Analyst access required", 403)
		return
	}
	key := s.exportAccess(w, r)
	if key == nil {
		return
	}
	job := r.PathValue("job")
	if !jobID.MatchString(job) {
		http.NotFound(w, r)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Workspace busy. Try again.", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	entries, err := s.history(ctx)
	if err != nil || len(entries) > maxJobs {
		http.Error(w, "Cannot verify history.", 503)
		return
	}
	var source string
	for _, j := range entries {
		if j.ID == job && j.Captured != nil {
			source = origin(j.Revision)
			break
		}
	}
	if source == "" {
		http.NotFound(w, r)
		return
	}
	_, p, err := s.db.Evidence(ctx, job)
	if err != nil || len(p.Coverage) == 0 {
		http.Error(w, "Saved inventory could not be verified.", 409)
		return
	}
	now := time.Now().UTC()
	idx, _ := s.research.Load(ctx, s.db, s.contextRoot, now, true)
	if idx == nil {
		http.Error(w, "No current signed advisory research. Check System health.", 409)
		return
	}
	result := inventoryReview{Schema: "krino.inventory-leads/v1", Job: job, Source: source, Snapshot: p.Digest, Subject: p.Coverage[0].Asset, Application: p.Coverage[0].App,
		Captured: p.Captured, At: now, Until: idx.Expires, Research: idx.Digest, ResearchSigner: idx.Signer}
	var hits []report.InventoryMatch
	if source == "Native · OCI inventory" && len(p.Inventories) == 1 {
		result.Count = len(p.Inventories[0].Packages)
		result.Gaps = p.Inventories[0].Gaps
		hits, err = idx.ArchiveMatches(p, now)
	} else {
		reviewed := s.signedInventory(ctx, job, p)
		if reviewed == nil {
			http.Error(w, "Select the original software inventory with a current signed review. Check the software authority and approval.", 409)
			return
		}
		result.Source = "Signed file inventory review"
		result.ReviewJob = reviewed.Software.Job
		result.Approval = reviewed.Software.Approval
		if reviewed.Software.Expires.Before(result.Until) {
			result.Until = reviewed.Software.Expires
		}
		inv := reviewed.Imports[0].File
		result.Count, result.Gaps, result.Captured = len(inv.Packages), inv.Gaps, inv.Captured
		hits, err = idx.InventoryMatches(reviewed, now)
	}
	if err != nil {
		http.Error(w, "Inventory cannot be matched with the current research.", 409)
		return
	}
	original := map[report.Identity]bool{}
	for _, finding := range p.Findings {
		original[finding.Identity] = true
	}
	for _, hit := range hits {
		result.Leads = append(result.Leads, inventoryLead{hit.Identity, hit.Assessment, hit.Priority, original[hit.Identity]})
	}
	data, err := json.Marshal(result, json.Deterministic(true))
	if err != nil || len(data) > 2<<20 {
		http.Error(w, "Inventory leads exceed local limits.", 413)
		return
	}
	if ctx.Err() != nil || !time.Now().Before(result.Until) {
		http.Error(w, "Review expired. Try again.", 409)
		return
	}
	send(w, 200, seal{key.Public().(ed25519.PublicKey), data, ed25519.Sign(key, data)})
}
