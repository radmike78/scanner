package main

import (
	"path/filepath"
	"slices"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/match"
)

// Report actionable local input problems without returning filenames, content,
// system errors or credentials. A successful open never establishes integrity.
// Hash and identity checks still run on every selected engine at execution.
func (w *worker) mediaIssues() map[string]string {
	issues := map[string]string{}
	ready := func(relative string, limit, exact int64, executable bool) bool {
		if limit <= 0 {
			return false
		}
		f, err := fileguard.Open(filepath.Join(w.root, relative), limit, false)
		if err != nil {
			return false
		}
		defer f.Close()
		st, err := f.Stat()
		return err == nil && st.Size() > 0 && (exact == 0 || st.Size() == exact) &&
			(!executable || st.Mode().Perm()&0100 != 0)
	}
	for name, f := range w.feeds {
		switch name {
		case "krino":
			ecosystems := []match.Ecosystem{match.EcoPyPI, match.EcoNPM, match.EcoMaven,
				match.EcoDebian, match.EcoUbuntu, match.EcoAlpine, match.EcoGo}
			if !slices.Contains(ecosystems, match.Ecosystem(f.Ecosystem)) {
				issues[name] = "ecosystem"
			} else if !ready(f.Ecosystem+".zip", 64<<20, 0, false) {
				issues[name] = "database"
			}
		case "grype":
			budget := f.Grype.DatabaseBudget(name, versions[name], f.Digest, f.Issued, f.Expires)
			if !ready("grype-bin", 200000000, 0, true) {
				issues[name] = "reader"
			} else if !ready("grype/6/vulnerability.db", budget, f.Grype.Bytes, false) {
				issues[name] = "database"
			}
		case "trivy":
			if !ready("trivy-bin", 200000000, 0, true) {
				issues[name] = "reader"
			} else if !ready("trivy/db/metadata.json", 8192, 0, false) {
				issues[name] = "metadata"
			} else if !ready("trivy/db/trivy.db", 1<<30, 0, false) {
				issues[name] = "database"
			}
		case "clair":
			if !ready("clair-state.json", 64<<10, 0, false) {
				issues[name] = "matcher"
			} else if !ready("clair.token", 4096, 0, false) {
				issues[name] = "credential"
			}
		}
	}
	return issues
}
