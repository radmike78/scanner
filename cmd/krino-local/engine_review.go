package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"net/http"
	"os"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
)

type engineReviewResult struct {
	*imageaudit.EngineReceipt
	Association *platform.ImageLink `json:"association,omitempty"`
}

// Resolve the exact current scan link from tenant-scoped database state,
// never from submitted registry metadata or a browser upload.
func (result *engineReviewResult) associate(links []platform.ImageLink, now time.Time) bool {
	if result.Link == "" {
		return len(links) == 0
	}
	for _, l := range links {
		if l.ID != result.Link {
			continue
		}
		if result.Association != nil || !l.Current || l.Profile != "" || l.Job != result.Job || l.Snapshot != result.Snapshot ||
			l.Image.Digest != result.Subject || l.Image.Platform != result.Platform || !now.Before(l.Due) {
			return false
		}
		result.Association = &l
		if l.Due.Before(result.Until) {
			result.Until = l.Due
		}
	}
	return result.Association != nil
}

func (s *localService) engineReview(w http.ResponseWriter, r *http.Request) {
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
	worker := false
	for _, j := range entries {
		if j.ID == job && j.Captured != nil && j.Revision == platform.SavedRevision(policy("offline-packages")) {
			worker = true
			break
		}
	}
	if !worker {
		http.NotFound(w, r)
		return
	}
	raw, p, err := s.db.Evidence(ctx, job)
	if err != nil || len(p.Coverage) == 0 {
		http.Error(w, "Saved assessment could not be verified.", 409)
		return
	}
	root, err := os.OpenRoot(s.contextRoot)
	if err != nil {
		http.Error(w, "Operator evidence volume unavailable.", 409)
		return
	}
	defer root.Close()
	read := platform.PeerReader(root)
	grant, err := read(job+".engine.json", 4096)
	if err != nil {
		http.Error(w, "No scanner inventory approval for this job. Ask the operator to stage the signed inventory exchange.", 409)
		return
	}
	var g imageaudit.EngineGrant
	if json.Unmarshal(grant, &g, json.RejectUnknownMembers(true)) != nil || g.Link != "" && !jobID.MatchString(g.Link) {
		http.Error(w, "Invalid scanner inventory approval.", 409)
		return
	}
	originals, err := retainedWorker(ctx, raw, os.Getenv("KRINO_RETAIN"))
	if err != nil {
		http.Error(w, "Retained originals unavailable, invalid or expired. Enable encrypted retention before scanning.", 409)
		return
	}
	scope := imageaudit.EvidenceScope{Tenant: "local", Job: job, Snapshot: p.Digest, Link: g.Link}
	receipt, err := imageaudit.BindInventories(ctx, scope, p, grant, originals, read, time.Now().UTC())
	if err != nil {
		http.Error(w, "Evidence incomplete, mismatched or expired. Check the pinned scanner and publisher files.", 409)
		return
	}
	result := engineReviewResult{EngineReceipt: receipt}
	links, err := s.db.ImageLinks(ctx)
	if err != nil || !result.associate(links[job], time.Now()) {
		http.Error(w, "Current registry association cannot be verified.", 409)
		return
	}
	data, err := json.Marshal(result, json.Deterministic(true))
	if err != nil || len(data) > 64<<10 || ctx.Err() != nil || !time.Now().Before(result.Until) {
		http.Error(w, "Review unavailable. Refresh the assessment.", 409)
		return
	}
	send(w, 200, seal{key.Public().(ed25519.PublicKey), data, ed25519.Sign(key, data)})
}
