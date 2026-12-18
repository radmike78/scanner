package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/platform"
)

func (s *localService) campaigns(w http.ResponseWriter, r *http.Request) {
	if !console.LocalReviewer(r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key")) {
		http.Error(w, "Evaluation login required", 403)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Another report is loading", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	jobs, err := s.history(ctx)
	if err != nil || len(jobs) > maxJobs {
		http.Error(w, "Assessment history unavailable", 503)
		return
	}
	now := time.Now().UTC()
	index, _ := s.research.Load(ctx, s.db, s.contextRoot, now, true)
	var desk console.LocalCampaigns
	saved := 0
	for _, j := range jobs {
		if j.Captured == nil {
			continue
		}
		backend, e := s.reviews.Reviews(ctx, j.ID)
		if e == nil {
			e = desk.AddWithResearch(ctx, backend, j.ID, origin(j.Revision), now, index, j.Revision == platform.SavedRevision(policy("offline-packages")))
		}
		if errors.Is(e, console.ErrCampaignLimit) {
			http.Error(w, "Too many campaign tasks. Review each saved assessment separately.", 413)
			return
		}
		if e != nil || ctx.Err() != nil {
			http.Error(w, "Could not verify every saved assessment and review. Refresh or open individual assessments.", 503)
			return
		}
		saved++
	}
	out, err := json.Marshal(map[string]any{"rows": desk.Rows(), "saved": saved, "other": len(jobs) - saved, "as_of": now})
	if err != nil || len(out) > 8<<20 {
		http.Error(w, "Campaign summary too large. Open individual assessments.", 413)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if _, err = w.Write(out); err != nil {
		return
	}
}
