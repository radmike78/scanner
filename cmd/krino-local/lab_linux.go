package main

import (
	"io"
	"net/http"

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

func buildGate() http.HandlerFunc { return automation.BuildGate("/build-lab", "local") }
