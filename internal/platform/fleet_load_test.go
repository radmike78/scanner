package platform

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// Only scripts/test_platform.sh local fleet prepares this disposable fixture.
// Seed through the real queue. Update timing starts after the signed inboxes exist.
func TestPrepareFleet(t *testing.T) {
	if os.Getenv("KRINO_FLEET_LAB") != "1" {
		t.Skip("requires disposable fleet instance")
	}
	dir := os.Getenv("KRINO_TEST_CONFIG_DIR")
	if !strings.HasPrefix(dir, "/tmp/krino-pg.") || filepath.Dir(dir) != "/tmp" || os.Getenv("KRINO_TEST_SOCKET") != filepath.Join(dir, "socket") {
		t.Fatal("lab required")
	}
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put := func(name string, b []byte) { must(os.WriteFile(filepath.Join(dir, name), b, 0600)) }
	fixture, err := os.ReadFile("../../testdata/software-review.json")
	must(err)
	for _, row := range [][3]string{{"blue", "app_a", "work_a"}, {"green", "app_b", "work_c"}} {
		tenant := row[0]
		db := database(t, row[1])
		need := Budget{CPU: 250, Memory: 128}
		worker, err := database(t, row[2]).Register(ctx, need)
		must(err)
		key, sign := reviewSigner(t)
		plan := fleetPolicy(tenant)
		for level := range plan.Hours {
			plan.Hours[level] = 1
		}
		must(os.Mkdir(filepath.Join(dir, tenant), 0700))
		put(tenant+".pub", key.Public)
		put(tenant+".pin", []byte(key.Pin))
		for i := range 500 {
			app := fmt.Sprintf("application-%02d", i%10)
			name := fmt.Sprintf("%s-host-%03d", tenant, i)
			id := fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
			var doc struct {
				Schema   string `json:"schema"`
				Captured string `json:"captured_at"`
				Assets   []struct {
					ID   string            `json:"id"`
					App  string            `json:"application"`
					Docs map[string][]byte `json:"documents"`
				} `json:"assets"`
			}
			must(json.Unmarshal(fixture, &doc))
			asset := &doc.Assets[0]
			asset.App = app
			asset.ID = "sha256:" + id
			for k, b := range asset.Docs {
				asset.Docs[k] = bytes.ReplaceAll(b, bytes.Repeat([]byte("a"), 64), []byte(id))
			}
			src, err := json.Marshal(doc, json.Deterministic(true))
			must(err)
			rec, err := db.Submit(ctx, Request{Source: src, Format: "results", Feed: strings.Repeat("a", 64), Need: need, Timeout: 120, Attempts: 2})
			must(err)
			state, err := worker.Process(ctx)
			must(err)
			if state != "partial" {
				t.Fatal(state)
			}
			plan.Owners[app] = fmt.Sprintf("team-%d", i%5)
			plan.Targets = append(plan.Targets, FleetTarget{rec.Job, name, app})
			c, err := db.SoftwareContext(ctx, rec.Job)
			must(err)
			a := c.Review
			a.Issued = time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
			a.Expires = a.Issued.Add(8 * time.Hour)
			a.Feed = strings.Repeat("b", 64)
			a.Source = "Synthetic load profile"
			a.Observations = []report.Observation{{Component: "abc", Installed: "2", Disposition: "affected", Advisory: "EXAMPLE-1", Severity: []string{"low", "medium", "high", "critical"}[i%4], Proposal: "demo=3"}}
			b, sig := sign(a)
			put(tenant+"/"+rec.Job+".json", b)
			put(tenant+"/"+rec.Job+".sig", sig)
		}
		must(worker.Drain(ctx))
		data, err := json.Marshal(plan)
		must(err)
		put(tenant+".json", data)
	}
}
