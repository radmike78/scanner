package main

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/radmike78/scanner/internal/automation"
)

// This route only rechecks observations. It has no credentials, job state,
// storage writes, target selector, approval or execution capability.
func reviewLab(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Local-Role") != "analyst" {
		http.Error(w, "Analyst key required", 403)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		http.Error(w, "Cannot read lab observations", 413)
		return
	}
	result, err := automation.Inspect(data)
	if err == nil {
		// Require a consistent baseline and rollback before displaying the
		// replay. Candidate failures must remain visible in a blocked receipt.
		_, err = result.Portfolio(0)
	}
	if err != nil {
		http.Error(w, "Unsupported observations or inconsistent baseline, artifact or recovery evidence", 422)
		return
	}
	if result.Failed == nil {
		result.Failed = []string{}
	}
	send(w, 200, result)
}

func (s *localService) buildGate() http.HandlerFunc {
	return automation.BuildGate("/build-lab", "local", s.currentBuild)
}

// Resolve the permit against the current database link and signed workload
// at both decisions. No job or evidence path is supplied by the browser.
func (s *localService) currentBuild(ctx context.Context, id, original, workload, repair string) bool {
	if !jobID.MatchString(id) {
		return false
	}
	links, err := s.db.ImageLinks(ctx)
	if err != nil {
		return false
	}
	for job, list := range links {
		for _, link := range list {
			if link.ID != id || !link.Current || link.Image.Digest != original || link.Image.Platform != "linux/amd64" || !time.Now().Before(link.Due) {
				continue
			}
			_, p, err := s.db.Evidence(ctx, job)
			if err != nil || p.Digest != link.Snapshot {
				return false
			}
			r := (&http.Request{}).WithContext(withImage(ctx, link))
			s.interpret(r, p, time.Now().UTC())
			w := p.Workload
			if w == nil || !time.Now().Before(w.Until) || w.Digest != workload || w.RepairDigest != repair || w.Python == nil || w.PythonHold != "" {
				return false
			}
			for _, f := range p.Findings {
				if f.Conflict || f.Response == nil || f.Response.Hold != "" || f.Overlap.Expected == 0 || f.Overlap.Complete != f.Overlap.Expected {
					return false
				}
			}
			return len(p.Findings) > 0
		}
	}
	return false
}
