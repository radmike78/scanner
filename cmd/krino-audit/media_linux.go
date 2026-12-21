package main

import (
	"encoding/json/v2"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/report"
)

// A worker is pinned to a single read-only mount. Cache admission failures
// at startup to keep catalog reads bounded. Execution rehashes every reader.
func readerPins(root string, feeds map[string]approval) map[string]bool {
	rejected := map[string]bool{}
	for name, pin := range map[string]string{"trivy": trivyReader, "grype": report.GrypeReader} {
		if _, ok := feeds[name]; ok {
			rejected[name] = !pinned(filepath.Join(root, name+"-bin"), pin, 200000000)
		}
	}
	return rejected
}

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
			if w.rejectedReaders[name] || !ready("grype-bin", 200000000, 0, true) {
				issues[name] = "reader"
			} else if !ready("grype/6/vulnerability.db", budget, f.Grype.Bytes, false) {
				issues[name] = "database"
			}
		case "trivy":
			if w.rejectedReaders[name] || !ready("trivy-bin", 200000000, 0, true) {
				issues[name] = "reader"
			} else if !ready("trivy/db/metadata.json", 8192, 0, false) {
				issues[name] = "metadata"
			} else if !ready("trivy/db/trivy.db", 1<<30, 0, false) {
				issues[name] = "database"
			}
		case "clair":
			if !ready("clair-state.json", 64<<10, 0, false) {
				issues[name] = "matcher"
			} else if token, err := read(filepath.Join(w.root, "clair.token"), 4096); err != nil || strings.TrimSpace(string(token)) == "" || strings.ContainsAny(strings.TrimSpace(string(token)), " \t\r\n") {
				issues[name] = "credential"
			} else if !w.clairMedia(f) {
				issues[name] = "matcher"
			} else {
				// No bearer, URL, layer or content leaves the worker during
				// diagnostics. This establishes listener reachability only.
				conn, err := net.DialTimeout("tcp", "127.0.0.1:6060", 300*time.Millisecond)
				if err != nil {
					issues[name] = "listener"
				} else {
					_ = conn.Close()
				}
			}
		}
	}
	return issues
}

func (w *worker) clairMedia(f approval) bool {
	raw, err := read(filepath.Join(w.root, "clair-state.json"), 64<<10)
	var doc struct {
		Version   string    `json:"version"`
		Issued    time.Time `json:"issued"`
		Manifests []string  `json:"manifests"`
	}
	if err != nil || hash(raw) != f.Digest || json.Unmarshal(raw, &doc) != nil || doc.Version != versions["clair"] || !doc.Issued.Equal(f.Issued) {
		return false
	}
	for _, img := range w.catalog.Images {
		if slices.Contains(doc.Manifests, img.Digest) {
			return true
		}
	}
	return false
}
