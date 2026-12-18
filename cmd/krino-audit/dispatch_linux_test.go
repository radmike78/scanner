//go:build linux && amd64

package main

import (
	"context"
	"encoding/json/v2"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
)

// Only the fixed pair inside the disposable comparison container. No target,
// service address, feed or command arguments may come from the caller.
func TestComparisonDispatch(t *testing.T) {
	if os.Getenv("KRINO_FIXED_DISPATCH") != "1" {
		t.Skip("disposable comparison only")
	}
	ticket, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	if err != nil || len(ticket) == 0 || len(ticket) > 1024 || os.Getuid() == 0 {
		t.Fatal("invalid fixture credentials")
	}
	root := t.TempDir()
	get := func(path string) []byte {
		b, err := read(path, 4<<20)
		if err != nil {
			t.Fatal("missing fixture", path)
		}
		return b
	}
	put := func(path string, data []byte) string {
		if err := os.WriteFile(filepath.Join(root, path), data, 0600); err != nil {
			t.Fatal(err)
		}
		return hash(data)
	}
	encode := func(doc any) []byte {
		b, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	meta := get("/test-trivy/db/metadata.json")
	var times struct{ UpdatedAt, NextUpdate time.Time }
	if json.Unmarshal(meta, &times) != nil || times.NextUpdate.Sub(times.UpdatedAt) != time.Hour {
		t.Fatal("bad fixture timestamps")
	}
	if err := os.MkdirAll(filepath.Join(root, "trivy/db"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/grype", "db", "import", "/lab.tar.gz")
	cmd.Env = []string{"HOME=/tmp", "GRYPE_DB_CACHE_DIR=" + filepath.Join(root, "grype"), "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false"}
	if cmd.Run() != nil {
		t.Fatal("fixture import")
	}
	p := policy{Tenant: "local", Expires: times.NextUpdate, Feeds: map[string]approval{}}
	var manifests []string
	for _, row := range [][3]string{
		{"/affected/image.tar", "702719b838d0eafda2729ac0d30bc2e800097228670e3ac0b193d0c4d2a9b8de", "53c35ca1e4583167575db1e525d059a45ccab8f590cefae875de0b387a268cc8"},
		{"/patched/image.tar", "75099c52f4f61f716d22170f6d18b87111bcd6ab66f759448ba5a08ce062547a", "61f2994f21fa16dcb30b95584271d31247ab5b99daa900b07f7eacd8fca5081e"},
	} {
		if put(row[2]+".tar", get(row[0])) != row[1] {
			t.Fatal("wrong fixture")
		}
		img := audit.Image{Application: "Synthetic regression", Digest: "sha256:" + row[2], Platform: "linux/amd64"}
		manifests = append(manifests, img.Digest)
		p.Images = append(p.Images, img)
	}
	put("clair.token", ticket)
	receipt := encode(map[string]any{"issued": times.UpdatedAt, "manifests": manifests, "version": versions["clair"]})
	p.Feeds["clair"] = approval{Issued: times.UpdatedAt, Expires: p.Expires, Digest: put("clair-state.json", receipt)}
	p.Feeds["trivy"] = approval{Issued: times.UpdatedAt, Expires: p.Expires, Metadata: put("trivy/db/metadata.json", meta), Digest: put("trivy/db/trivy.db", get("/test-trivy/db/trivy.db"))}
	p.Feeds["grype"] = approval{Issued: times.UpdatedAt, Expires: p.Expires, Digest: hash(get(filepath.Join(root, "grype/6/vulnerability.db")))}
	p.Feeds["krino"] = approval{Issued: times.UpdatedAt, Expires: p.Expires, Ecosystem: "PyPI", Digest: put("PyPI.zip", get("/test-native/PyPI.zip"))}
	pin := put("policy.json", encode(p))
	w, err := load(root, pin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"clair", "krino", "trivy", "grype"}
	for i, img := range p.Images {
		selections := [][]string{names}
		if i == 0 {
			for _, name := range names {
				selections = append(selections, []string{name})
			}
		}
		for _, engines := range selections {
			mode := "concurrent"
			if i == 1 || len(engines) == 1 {
				mode = "sequential"
			}
			req := audit.Selection{Image: img, Policy: pin, Engines: engines, Mode: mode}
			result, err := w.run(ctx, req, func(ev audit.Event) { t.Log(ev.Engine, ev.State) })
			if err != nil || len(result.Runs) != len(engines) {
				t.Fatal("dispatch rejected", err)
			}
			for _, r := range result.Runs {
				if r.Status != "partial" || len(r.Observations) != 1-i || i == 0 && r.Observations[0].Advisory != "KRINO-LAB-0001" {
					t.Fatal("wrong synthetic observation", r.Engine, r.Status)
				}
			}
			t.Log("synthetic worker", mode, engines, "observations per engine", 1-i)
		}
	}
}
