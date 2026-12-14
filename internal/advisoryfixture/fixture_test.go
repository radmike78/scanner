// Closed regression fixture. Only hard-coded inert inputs are accepted.
package advisoryfixture

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/ingest"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/report"
)

//go:embed testdata/advisory.json
var advisory []byte

const cve = "CVE-2021-44906"
const ghsa = "GHSA-xvch-5gv4-984h"

//go:embed feeds.json
var locked []byte

type feedLock struct {
	Trivy struct {
		Archive, Metadata string
		Updated, Expires  time.Time
	}
	Grype struct{ Archive, Updated string }
}

type sample struct {
	version, hash string
	expected      int
}

var samples = []sample{
	{"1.2.5", "fb112a66aaba5d5f99614321485ee8f5b17718d588cb8b475037201331a55b9d", 1},
	{"1.2.6", "471b180445cc4a2606b72e5f331c18d21e49dac338709da21cae853100aa1b8b", 0},
}

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func (s sample) inventory(t *testing.T) *asset.Asset {
	t.Helper()
	data, err := os.ReadFile("testdata/" + s.version + ".json")
	must(t, err)
	var bom struct {
		Components []struct{ Name, Version, PURL string }
	}
	must(t, json.Unmarshal(data, &bom))
	if digest(data) != s.hash || len(bom.Components) != 1 || bom.Components[0].Name != "minimist" || bom.Components[0].Version != s.version || bom.Components[0].PURL != "pkg:npm/minimist@"+s.version {
		t.Fatal("wrong synthetic metadata")
	}
	p := bom.Components[0]
	return &asset.Asset{ID: "sha256:" + s.hash, Packages: []asset.Package{{Name: p.Name, Version: p.Version, PURL: p.PURL, Type: "npm", ID: p.PURL}}}
}

// Restrict Krino's offline data to the factual projection of one OSV record.
func loadDB(t *testing.T) *match.DB {
	t.Helper()
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "npm.zip"))
	must(t, err)
	z := zip.NewWriter(f)
	w, err := z.Create(ghsa + ".json")
	must(t, err)
	_, err = w.Write(advisory)
	must(t, err)
	must(t, z.Close())
	must(t, f.Close())
	db, err := match.Load(dir, []match.Ecosystem{match.EcoNPM})
	must(t, err)
	if db.Count != 1 {
		t.Fatal("missing native record")
	}
	return db
}
func native(a *asset.Asset, db *match.DB) evidencebatch.Task {
	return evidencebatch.Task{Key: evidencebatch.Key{Engine: "krino", Subject: a.ID, Platform: "metadata", Version: "fixture-v1", Config: "osv-npm", Feed: digest(advisory)}, Need: evidencebatch.Budget{CPU: 100, Memory: 64}, Timeout: time.Second, Produce: func(ctx context.Context) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return json.Marshal(db.Match(a))
	}}
}
func TestNativeBoundaries(t *testing.T) {
	db := loadDB(t)
	for _, s := range samples {
		a := s.inventory(t)
		f := db.Match(a)
		if len(f) != s.expected || (s.expected == 1 && (f[0].RuleID != cve || f[0].FixedVersion != "1.2.6")) {
			t.Fatalf("native mismatch for %s: %+v", s.version, f)
		}
	}
}

func parseExternal(k evidencebatch.Key, raw []byte, a *asset.Asset) (*ingest.Report, error) {
	r, err := ingest.Parse(raw, a)
	if err != nil || r.Engine != k.Engine || r.Version != k.Version || r.Unmapped != 0 || len(r.Warnings) != 0 {
		return nil, errors.New("invalid source, version or coverage")
	}
	for _, f := range r.Findings {
		if f.Package == nil || f.Package.PackageID != a.Packages[0].ID || f.Package.PURL != a.Packages[0].PURL || f.RuleID != cve || f.Feed != "ghsa" {
			return nil, errors.New("unexpected observation")
		}
	}
	return r, nil
}

// Keep independent reports for portfolio evidence, including differences in
// proposed fixes. Do not infer independent intelligence from three matches.
func reconcile(t *testing.T, s sample, a *asset.Asset, tasks []evidencebatch.Task, results []evidencebatch.Result) {
	t.Helper()
	var external []*ingest.Report
	var own []finding.Finding
	runs := []map[string]any{{"engine": "clair", "status": "unavailable"}}
	gaps := 1
	if a.Kind == asset.KindContainerImage {
		runs = nil
		gaps = 0
	}
	for i, r := range results {
		k := tasks[i].Key
		status := r.Status
		if status == "insufficient_resources" {
			status = "unavailable"
		}
		run := map[string]any{"engine": k.Engine, "status": status, "version": k.Version, "feed": "sha256:" + k.Feed, "lineage": ghsa}
		if status == "unavailable" {
			run = map[string]any{"engine": k.Engine, "status": status}
		}
		runs = append(runs, run)
		if status != "complete" {
			gaps++
			continue
		}
		run["source_sha256"] = digest(r.Evidence)
		var findings []finding.Finding
		if k.Engine == "krino" {
			must(t, json.Unmarshal(r.Evidence, &own))
			findings = own
		} else {
			rep, err := parseExternal(k, r.Evidence, a)
			must(t, err)
			external = append(external, rep)
			findings = rep.Findings
		}
		t.Logf("metadata=%s engine=%s observations=%d evidence_sha256=%s", s.version, k.Engine, len(findings), digest(r.Evidence))
		if len(findings) != s.expected {
			t.Errorf("%s unexpected detection count %d", k.Engine, len(findings))
		}
		obs := []report.Observation{}
		for _, f := range findings {
			score := prioritize.Score(f, prioritize.Target{Asset: a}, prioritize.DefaultPolicy())
			if len(score.Reason) == 0 {
				t.Fatal("missing explanation")
			}
			obs = append(obs, report.Observation{Advisory: f.RuleID, Component: f.Package.PURL, Installed: f.Package.Version, Proposal: f.FixedVersion, Severity: string(f.Severity), Priority: string(score.Action), Rationale: strings.Join(score.Reason, ". "), Impact: "Inert input. Runtime impact unknown."})
		}
		run["observations"] = obs
	}
	kind := "metadata"
	if a.Kind == asset.KindContainerImage {
		kind = "container"
	}
	snapshot := map[string]any{"schema": "krino.snapshot/v1", "captured_at": time.Now().UTC(), "assets": []any{map[string]any{"id": a.ID, "kind": kind, "application": "synthetic", "expected": []string{"krino", "grype", "trivy", "clair"}, "runs": runs}}}
	raw, err := json.Marshal(snapshot)
	must(t, err)
	p, err := report.ReadPortfolio(bytes.NewReader(raw), false, "")
	must(t, err)
	if p.Totals.Gaps != gaps || p.Overlap.AllReported != 0 {
		t.Fatal("lost coverage gap")
	}
	if gaps != 1 {
		return
	}
	merged, summary := ingest.Reconcile(own, external, a)
	if p.Totals.Observations != 3*s.expected || p.Totals.Instances != s.expected || len(merged) != s.expected || len(summary.Warnings) != 0 {
		t.Fatalf("reconciliation %+v %+v", p.Totals, summary)
	}
	if s.expected == 1 {
		f := merged[0]
		if f.Consensus == nil || len(f.Consensus.Engines) != 3 || len(p.Findings[0].Overlap.SharedLineages) != 1 || len(p.Findings[0].Evidence) != 3 || f.RuleID != cve {
			t.Fatal("lost advisory identity or lineage")
		}
		score := prioritize.Score(f, prioritize.Target{Asset: a}, prioritize.DefaultPolicy())
		t.Logf("advisory=%s engines=%v lineage=%s priority=%s rationale=%q gaps=%d proposals_conflict=%t", f.RuleID, f.Consensus.Engines, ghsa, score.Action, score.Reason, p.Totals.Gaps, p.Findings[0].Conflict)
	}
}
