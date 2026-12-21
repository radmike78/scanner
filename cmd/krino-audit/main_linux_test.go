package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/report"
)

func TestApprovedPair(t *testing.T) {
	root := os.Getenv("KRINO_CERTIFI_TEST")
	if root == "" {
		t.Skip("use reviewed offline certifi test pair")
	}
	w, e := load(root, os.Getenv("KRINO_CERTIFI_PIN"), time.Now())
	if e != nil || len(w.catalog.Images) != 2 {
		t.Fatal("approval unavailable")
	}
	if _, e = load(root, hash([]byte("another policy")), time.Now()); e == nil {
		t.Fatal("substituted policy")
	}
	for j, img := range w.catalog.Images {
		s := audit.Selection{Policy: w.catalog.Policy, Image: img, Mode: "concurrent", Engines: []string{"krino", "trivy", "grype", "clair"}}
		for _, change := range []func(*audit.Selection){
			func(v *audit.Selection) { v.Image.Platform = "linux/arm64" },
			func(v *audit.Selection) { v.Image.Digest = "sha256:" + hash(nil) },
			func(v *audit.Selection) { v.Image.Application = "other" },
			func(v *audit.Selection) { v.Engines = []string{"grype", "grype"} },
			func(v *audit.Selection) { v.Policy = hash(nil) },
		} {
			v := s
			change(&v)
			if _, e := w.prepare(t.Context(), v, func(string) {}); e == nil {
				t.Fatal("invalid scope")
			}
		}
		start := time.Now()
		result, e := w.run(t.Context(), s, func(ev audit.Event) { t.Log(ev.Engine, ev.State) })
		if e != nil {
			t.Fatal(e)
		}
		data, e := result.Snapshot(s, start, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		p, e := report.ReadPortfolio(bytes.NewReader(data), false, "")
		if e != nil || len(p.Findings) != 1-j || result.Runs[0].Status != "partial" {
			t.Fatal(e, string(data))
		}
		if j == 0 && p.Findings[0].Advisory != "CVE-2024-39689" {
			t.Fatal("incorrect CVE")
		}
		for _, r := range result.Runs[1:] {
			if r.Status != "unavailable" {
				t.Fatal("missing provider counted as coverage")
			}
		}
		t.Log(string(data))
		s.Mode = "sequential"
		s.Engines = []string{"krino"}
		single, e := w.run(t.Context(), s, func(audit.Event) {})
		if e != nil || len(single.Runs) != 1 || len(single.Runs[0].Observations) != 1-j {
			t.Fatal(e)
		}
	}
}
func TestApproval(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	img := audit.Image{Application: "Unit", Platform: "linux/amd64", Digest: "sha256:" + hash(nil)}
	p := policy{Tenant: "local", Expires: now.Add(time.Hour), Images: []audit.Image{img}}
	open := func(p policy) (*worker, error) {
		b, e := json.Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "policy.json"), b, 0600); e != nil {
			t.Fatal(e)
		}
		return load(dir, hash(b), now)
	}
	w, e := open(p)
	if e != nil {
		t.Fatal(e)
	}
	s := audit.Selection{Policy: w.catalog.Policy, Image: img, Mode: "sequential", Engines: []string{"trivy"}}
	if _, e = w.run(context.Background(), s, func(audit.Event) {}); e == nil {
		t.Fatal("missing archive")
	}
	fixed := p
	fixed.Feeds = map[string]approval{"trivy": {Issued: now, Expires: p.Expires, Digest: hash(nil), Basis: "historical"}}
	ready, err := open(fixed)
	if err != nil || ready.catalog.Identities["trivy"].Digest != hash(nil) || ready.catalog.Identities["trivy"].Basis != "historical" {
		t.Fatal("missing feed provenance")
	}
	for _, change := range []func(*policy){
		func(v *policy) {
			v.Feeds = map[string]approval{"trivy": {Issued: now, Expires: p.Expires, Digest: hash(nil), Basis: "verified"}}
		},
		func(v *policy) { v.Tenant = "other" },
		func(v *policy) { v.Images = append(v.Images, img) },
		func(v *policy) { v.Expires = now },
		func(v *policy) { v.Expires = now.Add(25 * time.Hour) },
		func(v *policy) { v.Feeds = map[string]approval{"other": {}} },
	} {
		v := p
		change(&v)
		if _, e = open(v); e == nil {
			t.Fatal("invalid approval")
		}
	}
}

func TestScopedGrypePolicy(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	pin := hash([]byte("immutable"))
	g := report.GrypeSnapshot{Scope: "local", Decision: pin, Compatibility: pin, Schema: pin, Reader: report.GrypeReader, Database: pin, Bytes: 2924519424, Issued: now.Unix(), Expires: now.Unix() + 600}
	settings := policy{Tenant: "local", Images: []audit.Image{{Application: "Unit", Platform: "linux/amd64", Digest: "sha256:" + hash(nil)}}, Expires: now.Add(time.Minute)}
	for _, bad := range []string{"", "tenant", "digest", "expiry", "size", "unapproved"} {
		f := approval{Grype: g, Digest: pin, Issued: now, Expires: now.Add(10 * time.Minute)}
		switch bad {
		case "tenant":
			f.Grype.Scope = "other"
		case "digest":
			f.Digest = hash(nil)
		case "expiry":
			f.Grype.Expires--
		case "size":
			f.Grype.Bytes = 5 << 30
		case "unapproved":
			f.Grype.Compatibility = ""
		}
		settings.Feeds = map[string]approval{"grype": f}
		raw, err := json.Marshal(settings)
		if err != nil || os.WriteFile(filepath.Join(dir, "policy.json"), raw, 0600) != nil {
			t.Fatal("fixture")
		}
		if _, err = load(dir, hash(raw), now); (err == nil) != (bad == "") {
			t.Fatalf("unexpected admission %q", bad)
		}
	}
	db := filepath.Join(dir, "db")
	if os.WriteFile(db, []byte("immutable"), 0600) != nil || !pinnedSize(db, pin, 9, 9) || pinnedSize(db, pin, 10, 10) || pinnedSize(db, pin, 8, 8) {
		t.Fatal("exact length")
	}
}

func TestMediaReadinessIsPerScanner(t *testing.T) {
	dir := t.TempDir()
	w := worker{root: dir, feeds: map[string]approval{"krino": {Ecosystem: "npm"}, "trivy": {}, "grype": {}, "clair": {}}}
	issues := w.mediaIssues()
	if len(issues) != 4 || issues["krino"] != "database" || issues["trivy"] != "reader" || issues["grype"] != "reader" || issues["clair"] != "matcher" {
		t.Fatal(issues)
	}
	for _, f := range []string{"npm.zip", "trivy-bin", "grype-bin", "clair-state.json"} {
		name := filepath.Join(dir, f)
		if e := os.WriteFile(name, []byte("test"), 0600); e != nil {
			t.Fatal(e)
		}
		if f == "trivy-bin" {
			if e := os.Chmod(name, 0500); e != nil {
				t.Fatal(e)
			}
		}
	}
	issues = w.mediaIssues()
	if len(issues) != 3 || issues["trivy"] != "metadata" || issues["grype"] != "reader" || issues["clair"] != "credential" {
		t.Fatal(issues)
	}
	w.feeds["krino"] = approval{Ecosystem: "../unsafe"}
	if w.mediaIssues()["krino"] != "ecosystem" {
		t.Fatal("unsupported ecosystem")
	}
}
func TestReaderAdmissionAndMatcherScope(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"grype-bin", "trivy-bin"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("executable but not authorized"), 0500); err != nil {
			t.Fatal(err)
		}
	}
	feeds := map[string]approval{"grype": {}, "trivy": {}}
	w := worker{root: root, feeds: feeds, rejectedReaders: readerPins(root, feeds)}
	if issues := w.mediaIssues(); issues["grype"] != "reader" || issues["trivy"] != "reader" {
		t.Fatal("accepted an unpinned binary")
	}
	now := time.Now().UTC()
	w.catalog.Images = []audit.Image{{Digest: "sha256:" + hash([]byte("app"))}}
	approved := func(version, manifest string) approval {
		data, e := json.Marshal(map[string]any{"version": version, "issued": now, "manifests": []string{manifest}})
		if e != nil || os.WriteFile(filepath.Join(root, "clair-state.json"), data, 0600) != nil {
			t.Fatal("test receipt")
		}
		return approval{Issued: now, Digest: hash(data)}
	}
	good := approved(versions["clair"], w.catalog.Images[0].Digest)
	if !w.clairMedia(good) || w.clairMedia(approved("other", w.catalog.Images[0].Digest)) || w.clairMedia(approved(versions["clair"], "sha256:"+hash(nil))) || w.clairMedia(good) {
		t.Fatal("mismatched receipt scope, version or digest")
	}
}
