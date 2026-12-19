package imageaudit

import (
	"github.com/radmike78/scanner/pkg/report"
	"strings"
	"testing"
	"time"
)

func TestSelections(t *testing.T) {
	pin := strings.Repeat("1", 64)
	img := Image{Application: "lab", Digest: "sha256:" + pin, Platform: "linux/amd64"}
	now := time.Now()
	for _, mode := range []string{"sequential", "concurrent", "adaptive"} {
		for mask := 0; mask < 16; mask++ {
			s := Selection{Image: img, Policy: pin, Mode: mode}
			r := Result{Started: now, Finished: now, Expires: now.Add(time.Hour), Inventory: pin}
			for i, engine := range []string{"krino", "trivy", "grype", "clair"} {
				if mask&(1<<i) != 0 {
					s.Engines = append(s.Engines, engine)
					r.Runs = append(r.Runs, Run{Engine: engine, Status: "unavailable"})
				}
			}
			r.Request = s
			_, err := r.Snapshot(s, now, now)
			if (err == nil) != (mask != 0) {
				t.Fatal(mode, mask, err)
			}
			if mask == 0 {
				continue
			}
			r.Runs[0].Status = "insufficient_resources"
			if _, err = r.Snapshot(s, now, now); err != nil || r.Runs[0].Status != "insufficient_resources" {
				t.Fatal("resource gap")
			}
			bad := r
			bad.Expires = now
			if _, err = bad.Snapshot(s, now, now); err == nil {
				t.Fatal("expired")
			}
			bad = r
			bad.Request.Image.Platform = "linux/arm64"
			if _, err = bad.Snapshot(s, now, now); err == nil {
				t.Fatal("platform mismatch")
			}
			r.Runs[0].Status = "complete"
			if _, err = r.Snapshot(s, now, now); err == nil {
				t.Fatal("complete")
			}
			r.Runs[0].Status = "partial"
			if _, err = r.Snapshot(s, now, now); err == nil {
				t.Fatal("missing hash")
			}
			r.Runs[0].Status = "failed"
			r.Runs[0].Observations = []report.Observation{{Advisory: "CVE-2024-39689"}}
			if _, err = r.Snapshot(s, now, now); err == nil {
				t.Fatal("unvalidated observations")
			}
		}
	}
}
