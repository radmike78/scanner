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
	for _, change := range []func(*policy){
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
