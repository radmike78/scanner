package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/finding"
)

// exploitedBundle writes a scan that found a vulnerability known to be
// exploited, which is what the European notices are drafted for.
func exploitedBundle(t *testing.T) string {
	t.Helper()
	b := bundle.Bundle{Graph: asset.Graph{Assets: []asset.Asset{{ID: "img", Kind: asset.KindContainerImage, Name: "registry.example/shop/web:1.4",
		Packages: []asset.Package{{Name: "freetype", Version: "2.12.1-5", Type: "deb"}}}}},
		Findings: []finding.Finding{{ID: "CVE-2025-27363/freetype", RuleID: "CVE-2025-27363", Category: finding.CategoryVulnerability, Asset: "img", Severity: finding.SeverityHigh, FixedVersion: "2.12.1-5+deb12u4",
			Package: &finding.PackageRef{PackageID: "deb:freetype", Name: "freetype", Version: "2.12.1-5", Type: "deb"},
			Threat:  finding.Threat{KEV: true, KEVAddedAt: time.Date(2025, 5, 6, 0, 0, 0, 0, time.UTC), EUExploited: true}}}}
	var buf bytes.Buffer
	if err := b.Write(&buf); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "scan.json")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// When the organisation became aware of exploitation is typed once, in
// the console or at a terminal, and both ways of writing the papers use
// it.
func TestWhenExploitationBecameKnownIsKeptForThePapers(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".local", "state", "krino", "console")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	u := startUI(t, dir, instant)
	u.signIn()

	// What is refused.
	for _, bad := range []string{
		`{"vulnerability":"not an id","at":"2026-12-20T09:30:00Z"}`,
		`{"vulnerability":"CVE-2025-27363","at":"tomorrow"}`,
		`{"vulnerability":"CVE-2025-27363","at":"2999-01-01T00:00:00Z"}`,
		`{"vulnerability":"CVE-2025-27363","at":"1990-01-01T00:00:00Z"}`,
		`{"vulnerability":"CVE-2025-27363","at":"2026-12-20T09:30:00Z","extra":1}`,
	} {
		if code, body := u.do("POST", "/api/papers/aware", bad, nil); code != 400 {
			t.Errorf("%s was accepted: %d %s", bad, code, body)
		}
	}
	code, body := u.do("POST", "/api/papers/aware", `{"vulnerability":"cve-2025-27363","at":"2026-12-20T09:30:00Z"}`, nil)
	if code != 200 || !strings.Contains(body, `"became_aware":[{"vulnerability":"CVE-2025-27363","at":"2026-12-20T09:30:00Z"}]`) {
		t.Fatalf("recording it: %d %s", code, body)
	}

	// At a terminal it is the same list.
	var out bytes.Buffer
	if err := uiPapersCmd(&out, nil); err != nil || !strings.Contains(out.String(), "CVE-2025-27363 on 20 Dec 2026 09:30 UTC") {
		t.Fatalf("krino ui papers: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := uiPapersCmd(&out, []string{"aware", "CVE-2026-1000", "2026-12-21T08:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := uiPapersCmd(&out, []string{"aware", "CVE-2026-1000", "2999-01-01"}); err == nil {
		t.Error("a time that has not happened was accepted at a terminal")
	}
	if _, body := u.do("GET", "/api/papers", "", nil); !strings.Contains(body, "CVE-2026-1000") {
		t.Errorf("the console does not show what the terminal recorded: %s", body)
	}

	// The papers written from a terminal use it, and say so.
	scan, pack := exploitedBundle(t), filepath.Join(t.TempDir(), "pack")
	out.Reset()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	if err := writeEvidence([]string{"--bundle", scan, "--out", pack}, &out, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "became aware of exploitation") {
		t.Errorf("the command does not say it used what is saved:\n%s", out.String())
	}
	notices, err := os.ReadFile(filepath.Join(pack, "eu-cra", "draft-notices.json"))
	if err != nil || !strings.Contains(string(notices), `"became_aware": "2026-12-20T09:30:00Z"`) && !strings.Contains(string(notices), `"became_aware":"2026-12-20T09:30:00Z"`) {
		t.Fatalf("the European draft does not carry the time: %v\n%.600s", err, notices)
	}
	// A paper for a moment before it was known does not carry it.
	early := filepath.Join(t.TempDir(), "early")
	if err := writeEvidence([]string{"--bundle", scan, "--out", early}, &out, time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if notices, _ := os.ReadFile(filepath.Join(early, "eu-cra", "draft-notices.json")); strings.Contains(string(notices), "became_aware") {
		t.Errorf("a paper for an earlier moment knows what was learned later:\n%.600s", notices)
	}
	// And one written with --no-saved uses nothing that is saved.
	bare := filepath.Join(t.TempDir(), "bare")
	if err := writeEvidence([]string{"--bundle", scan, "--out", bare, "--no-saved"}, &out, now); err != nil {
		t.Fatal(err)
	}
	if notices, _ := os.ReadFile(filepath.Join(bare, "eu-cra", "draft-notices.json")); strings.Contains(string(notices), "became_aware") {
		t.Errorf("--no-saved used what is saved:\n%.600s", notices)
	}
	// The pack has the list of what is installed.
	if _, err := os.Stat(filepath.Join(pack, "bill-of-materials", "bill-of-materials.cdx.json")); err != nil {
		t.Errorf("the pack has no bill of materials: %v", err)
	}

	// Removing it, from either side.
	if code, body := u.do("POST", "/api/papers/aware", `{"vulnerability":"CVE-2025-27363","remove":true}`, nil); code != 200 || strings.Contains(body, "CVE-2025-27363") {
		t.Errorf("removing it: %d %s", code, body)
	}
	out.Reset()
	if err := uiPapersCmd(&out, []string{"aware", "CVE-2026-1000", "--remove"}); err != nil || !strings.Contains(out.String(), "nothing recorded") {
		t.Errorf("removing at a terminal: %v\n%s", err, out.String())
	}
	seen := map[string]bool{}
	for _, e := range u.activity() {
		seen[e.Action+" from "+e.From] = true
	}
	if !seen["recorded when exploitation became known from command line"] {
		t.Errorf("the record: %v", seen)
	}
}
