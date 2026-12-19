package main

import (
	"archive/tar"
	"bytes"
	"encoding/json/v2"
	"encoding/pem"
	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/report"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A controlled, non-executing package pair. Exercises transport and missing
// provider handling, not qualification of the three unavailable providers.
func TestRegistryPackagePair(t *testing.T) {
	root := os.Getenv("KRINO_CERTIFI_TEST")
	if root == "" {
		t.Skip("use the approved certifi pair")
	}
	original, e := load(root, os.Getenv("KRINO_CERTIFI_PIN"), time.Now())
	if e != nil || len(original.catalog.Images) != 2 || len(original.catalog.Feeds) != 1 {
		t.Fatal("wrong lab policy")
	}
	store := map[string][]byte{}
	for _, img := range original.catalog.Images {
		raw, err := read(filepath.Join(root, img.Digest[7:]+".tar"), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(bytes.NewReader(raw))
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if id, ok := strings.CutPrefix(h.Name, "blobs/sha256/"); ok {
				path := "/blobs/sha256:" + id
				if id == img.Digest[7:] {
					path = "/manifests/" + img.Digest
				}
				b, e := io.ReadAll(tr)
				if e != nil || hash(b) != id {
					t.Fatal("unverified fixture")
				}
				store["/v2/lab/certifi"+path] = b
			}
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := store[r.URL.Path]
		if !ok || r.Header.Get("Authorization") != "Bearer fixture" || r.Method != "GET" {
			w.WriteHeader(403)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	dir := t.TempDir()
	put := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	enc := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ca := put("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	auth := put("auth", enc(map[string]string{"host": host, "token": "fixture"}))
	policyCopy := policy{Tenant: "local", Expires: original.catalog.Expires, Images: original.catalog.Images, Feeds: original.feeds}
	relayPolicy := registry.TransferPolicy{Expires: policyCopy.Expires, Connections: []registry.Connection{{Tenant: "local", ID: "lab", Host: host, Repositories: []string{"lab/certifi"}, Credential: auth, CA: ca, Rate: 50, Page: 5, Interval: 60}}}
	for i, img := range policyCopy.Images {
		origin := registry.Origin{Registry: "lab", Authority: host, Repository: "lab/certifi"}
		policyCopy.Images[i].Origin = origin
		relayPolicy.Grants = append(relayPolicy.Grants, registry.Grant{Origin: origin, Digest: img.Digest, Platform: img.Platform})
	}
	approved := enc(policyCopy)
	relayPolicy.AuditPin = hash(approved)
	raw := enc(relayPolicy)
	relay, e := registry.NewRelay(raw, hash(raw), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	socket := filepath.Join(dir, "relay.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	srv := &http.Server{Handler: relay, ReadHeaderTimeout: time.Second}
	go srv.Serve(listener)
	defer srv.Close()
	work := t.TempDir()
	feed, err := read(filepath.Join(root, "PyPI.zip"), 1<<20)
	if err != nil || os.WriteFile(filepath.Join(work, "PyPI.zip"), feed, 0600) != nil || os.WriteFile(filepath.Join(work, "policy.json"), approved, 0600) != nil {
		t.Fatal("fixture feed")
	}
	w, e := load(work, relayPolicy.AuditPin, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	w.relay = socket
	names := []string{"krino", "trivy", "grype", "clair"}
	for j, img := range w.catalog.Images {
		if img.Digest != []string{"sha256:87d97b0b606a67e4a4865cf8bb4976d2a7d72e13aeff6e66818ea01bf5c81b4b", "sha256:f108576473f7483052be5fad360322ff77fa4e189cb83e3a31aa2d6dc30a788c"}[j] {
			t.Fatal("different pair")
		}
		for _, mode := range []string{"adaptive", "sequential", "concurrent"} {
			for mask := 1; mask <= 15; mask++ {
				s := imageaudit.Selection{Policy: w.catalog.Policy, Image: img, Mode: mode}
				for i, n := range names {
					if mask&(1<<i) != 0 {
						s.Engines = append(s.Engines, n)
					}
				}
				start := time.Now()
				var stages []string
				result, e := w.run(t.Context(), s, func(ev imageaudit.Event) {
					if ev.Engine == "" {
						stages = append(stages, ev.State)
					}
				})
				if !slices.Equal(stages, []string{"acquiring", "inventory"}) {
					t.Fatal(stages)
				}
				if e != nil {
					t.Fatal(mask, mode, e)
				}
				raw, e := result.Snapshot(s, start, time.Now())
				if e != nil {
					t.Fatal(e)
				}
				p, e := report.ReadPortfolio(bytes.NewReader(raw), false, "")
				if e != nil || len(p.Coverage) != len(s.Engines) {
					t.Fatal("coverage", e)
				}
				var states []string
				left := map[string]bool{}
				for _, n := range s.Engines {
					left[n] = true
				}
				for _, r := range p.Coverage {
					expected := "unavailable"
					if r.Engine == "krino" {
						expected = "partial"
					}
					if !left[r.Engine] || r.Status != expected {
						t.Fatal(r.Engine, r.Status, expected)
					}
					delete(left, r.Engine)
					states = append(states, r.Engine+"="+r.Status)
				}
				if len(p.Findings) != (1-j)*(mask&1) {
					t.Fatal("unexpected observations")
				}
				if len(p.Findings) != 0 && p.Findings[0].Advisory != "CVE-2024-39689" {
					t.Fatal("unexpected CVE")
				}
				t.Logf("release=%s mode=%s mask=%d %s observations=%d duration_us=%d", img.Application, mode, mask, strings.Join(states, " "), len(p.Findings), time.Since(start).Microseconds())
			}
		}
	}
}
