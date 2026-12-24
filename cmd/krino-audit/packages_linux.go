package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/ingest"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/report"
)

const trivyReader = "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"

var versions = map[string]string{"krino": "osv-v1", "trivy": "0.77.0", "grype": "0.122.1", "clair": "4.9.0"}

// Inputs are mounted read-only by the operator. Files are additionally
// checked before use. A pin never authorizes a path or executable argument.
func pinned(name, digest string, limit int64) bool {
	return pinnedSize(name, digest, limit, 0)
}
func pinnedSize(name, digest string, limit, exact int64) bool {
	if limit < 1 {
		return false
	}
	file, e := fileguard.Open(name, limit, false)
	if e != nil {
		return false
	}
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit || exact > 0 && st.Size() != exact {
		return false
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(file, limit+1))
	return e == nil && n == st.Size() && fmt.Sprintf("%x", h.Sum(nil)) == digest
}

type limited struct {
	buf    bytes.Buffer
	cancel context.CancelFunc
}

func (l *limited) Write(p []byte) (int, error) {
	if len(p) > 1<<20-l.buf.Len() {
		l.cancel()
		return 0, invalid
	}
	return l.buf.Write(p)
}
func (a subject) execute(ctx context.Context, root, name string, f approval) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if name == "krino" {
		eco := match.Ecosystem(f.Ecosystem)
		if !slices.Contains([]match.Ecosystem{match.EcoPyPI, match.EcoNPM, match.EcoMaven, match.EcoDebian, match.EcoUbuntu, match.EcoAlpine, match.EcoGo}, eco) || !slices.Contains(match.EcosystemsFor(a.inventory), eco) {
			return nil, evidencebatch.ErrUnsupported
		}
		if !pinned(filepath.Join(root, f.Ecosystem+".zip"), f.Digest, 64<<20) {
			return nil, invalid
		}
		db, e := match.Load(root, []match.Ecosystem{eco})
		if e != nil || db.Count == 0 || ctx.Err() != nil {
			return nil, invalid
		}
		findings := db.Match(a.inventory)
		if db.Err() != nil {
			return nil, invalid
		}
		if len(findings) > 2000 {
			return nil, evidencebatch.ErrPartial
		}
		return json.Marshal(findings, json.Deterministic(true))
	}
	if name == "clair" {
		return a.clair(ctx, root, f)
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	var cmd *exec.Cmd
	switch name {
	case "trivy":
		meta, e := read("/approved/trivy/db/metadata.json", 8192)
		var db struct{ UpdatedAt, NextUpdate time.Time }
		if e != nil || hash(meta) != f.Metadata || json.Unmarshal(meta, &db) != nil || !db.UpdatedAt.Equal(f.Issued) || f.Expires.After(db.NextUpdate) || !pinned("/approved/trivy-bin", trivyReader, 200000000) || !pinned("/approved/trivy/db/trivy.db", f.Digest, 1<<30) {
			return nil, invalid
		}
		cmd = exec.CommandContext(child, "/approved/trivy-bin", "image", "--input", "image.tar", "--cache-dir", "/approved/trivy", "--cache-backend", "memory", "--scanners", "vuln", "--list-all-pkgs", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--disable-telemetry", "--skip-version-check", "--format", "json")
	case "grype":
		budget := f.Grype.DatabaseBudget(name, versions[name], f.Digest, f.Issued, f.Expires)
		if !pinned("/approved/grype-bin", report.GrypeReader, 200000000) || !pinnedSize(filepath.Join(root, "grype/6/vulnerability.db"), f.Digest, budget, f.Grype.Bytes) {
			return nil, invalid
		}
		cmd = exec.CommandContext(child, "/approved/grype-bin", "oci-archive:image.tar", "-o", "json")
	default:
		return nil, invalid
	}
	cmd.Dir = filepath.Dir(a.file)
	cmd.Env = []string{"HOME=/tmp", "GOMAXPROCS=1", "GRYPE_DB_CACHE_DIR=" + filepath.Join(root, "grype"), "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_EXTERNAL_SOURCES_ENABLE=false"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	out := &limited{cancel: cancel}
	cmd.Stdout = out
	cmd.Stderr = &limited{cancel: cancel}
	if cmd.Run() != nil || child.Err() != nil {
		return nil, invalid
	}
	if name == "grype" {
		var g struct {
			Descriptor struct {
				DB struct {
					Status struct {
						Valid bool      `json:"valid"`
						Built time.Time `json:"built"`
					} `json:"status"`
				} `json:"db"`
			} `json:"descriptor"`
		}
		if json.Unmarshal(out.buf.Bytes(), &g) != nil || !g.Descriptor.DB.Status.Valid || !g.Descriptor.DB.Status.Built.Equal(f.Issued) {
			return nil, invalid
		}
	}
	return out.buf.Bytes(), nil
}

func (a subject) interpret(name string, b []byte) ([]report.Observation, error) {
	if name == "clair" {
		return report.ClairImageObservations(a.inventory, b)
	}
	var fs []finding.Finding
	if name == "krino" {
		if json.Unmarshal(b, &fs) != nil {
			return nil, invalid
		}
	} else {
		if !a.bound(name, b) {
			return nil, invalid
		}
		r, e := ingest.Parse(b, a.inventory)
		if e != nil || r.Engine != name || r.Unmapped != 0 || r.Version != versions[name] || len(r.Warnings) > 0 || r.Digest != "" && r.Digest != a.image.Digest {
			return nil, invalid
		}
		fs = r.Findings
	}
	if len(fs) > 2000 {
		return nil, evidencebatch.ErrPartial
	}
	installed := map[string][2]string{}
	for _, p := range a.inventory.Packages {
		installed[p.ID] = [2]string{p.Name, p.Version}
	}
	out := []report.Observation{}
	for _, v := range fs {
		p := v.Package
		if p == nil || p.PackageID == "" || p.Version == "" || installed[p.PackageID] != ([2]string{p.Name, p.Version}) || v.RuleID == "" {
			return nil, evidencebatch.ErrPartial
		}
		out = append(out, report.Observation{Advisory: v.RuleID, Component: p.PackageID, Installed: p.Version, Severity: strings.ToLower(string(v.Severity)), Proposal: v.FixedVersion})
	}
	return out, nil
}

// Archive readers may emit an image configuration identity without any
// repository digest. Verify it against the already verified manifest.
func (a subject) bound(engine string, b []byte) bool {
	if engine == "trivy" {
		var doc struct {
			SchemaVersion int    `json:"SchemaVersion"`
			ArtifactType  string `json:"ArtifactType"`
			Metadata      struct {
				ImageID string `json:"ImageID"`
			} `json:"Metadata"`
			Results []struct {
				Packages []struct {
					Name    string `json:"Name"`
					Version string `json:"Version"`
				} `json:"Packages"`
				Modified []struct{} `json:"ModifiedFindings"`
			} `json:"Results"`
		}
		if json.Unmarshal(b, &doc) != nil || doc.SchemaVersion != 2 || doc.ArtifactType != "container_image" || doc.Metadata.ImageID != a.config {
			return false
		}
		seen := map[[2]string]bool{}
		for _, res := range doc.Results {
			if len(res.Modified) > 0 {
				return false
			}
			for _, p := range res.Packages {
				seen[[2]string{p.Name, p.Version}] = true
			}
		}
		for _, p := range a.inventory.Packages {
			if seen[[2]string{p.Name, p.Version}] {
				return true
			}
		}
		return false
	}
	var doc struct {
		Source struct {
			Type   string `json:"type"`
			Target struct {
				ImageID  string `json:"imageID"`
				Manifest string `json:"manifestDigest"`
			} `json:"target"`
		} `json:"source"`
		Matches []struct{} `json:"matches"`
		Ignored []struct{} `json:"ignoredMatches"`
	}
	return engine == "grype" && json.Unmarshal(b, &doc) == nil && doc.Source.Type == "image" && doc.Source.Target.ImageID == a.config && doc.Source.Target.Manifest == a.image.Digest && doc.Matches != nil && len(doc.Ignored) == 0
}
