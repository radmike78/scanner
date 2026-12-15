//go:build linux && amd64

package advisoryfixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/match"
)

// Fixed, inert archives produced by scripts/testdata/inert_images.py.
// Pin the entire tar as well as the selected manifest. No target parameter.
var fixedImages = [2]struct{ archive, manifest string }{
	{"033f41d8437e410e8cc603f521faed684711ee72695cf57c24c2eed898937797", "sha256:2189ef65354e6064f657a2636c773a1213c5f35cbee7c993d71b854175cdc116"},
	{"633cd6539e6ec4ace2194a6dd32d1660afbf69b440be3ac4727c3641f1821f0d", "sha256:4533716194a10c29cd5b7a55c0fe1cc64c3682e4cfb845fc02099af612bd69aa"},
}

func inventory(t *testing.T, i int, b []byte) (*asset.Asset, string) {
	t.Helper()
	p := fixedImages[i]
	if digest(b) != p.archive {
		t.Fatal("archive pin mismatch")
	}
	a, cfg, err := collect.OfflineImage(bytes.NewReader(b), p.manifest)
	must(t, err)
	if a.Partial || len(a.Gaps) != 0 || len(a.Packages) != 2 {
		t.Fatal("incomplete OCI inventory")
	}
	if a.Packages[0].Name != "minimist" {
		a.Packages[0], a.Packages[1] = a.Packages[1], a.Packages[0]
	}
	if a.Packages[0].Version != samples[i].version || a.Packages[0].Name != "minimist" || a.Packages[1].Name != "krino-inert-marker" || a.Packages[1].Version != "0.0.1" {
		t.Fatal("wrong OCI inventory")
	}
	return a, cfg
}

func checkImage(engine string, raw []byte, cfg string, s sample, pins feedLock) error {
	var doc struct {
		ArtifactType string
		Metadata     struct{ ImageID string }
		Results      []struct {
			Packages []struct{ Name, Version string }
		}
		Descriptor struct {
			DB struct {
				Status struct {
					Valid bool
					Built string
				}
			}
		}
		Source struct {
			Type   string
			Target struct{ ImageID string }
		}
	}
	if json.Unmarshal(raw, &doc) != nil {
		return errors.New("unexpected image document")
	}
	if engine == "grype" {
		status := doc.Descriptor.DB.Status
		if !status.Valid || status.Built != pins.Grype.Updated || doc.Source.Type != "image" || doc.Source.Target.ImageID != cfg {
			return errors.New("Grype image or database mismatch")
		}
		return nil
	}
	if doc.ArtifactType != "container_image" || doc.Metadata.ImageID != cfg {
		return errors.New("Trivy image mismatch")
	}
	want := map[string]string{"minimist": s.version, "krino-inert-marker": "0.0.1"}
	for _, r := range doc.Results {
		for _, p := range r.Packages {
			if v, ok := want[p.Name]; ok && p.Version == v {
				delete(want, p.Name)
			}
		}
	}
	if len(want) > 0 {
		return errors.New("Trivy inventory incomplete")
	}
	return nil
}

func imagePair(t *testing.T, pins feedLock, db *match.DB, until time.Time) {
	for i, s := range samples {
		b, err := os.ReadFile("/testdata/" + s.version + ".tar")
		must(t, err)
		a, cfg := inventory(t, i, b)
		tasks := []evidencebatch.Task{externalTask("trivy", s, a, pins, cfg), externalTask("grype", s, a, pins, cfg), native(a, db)}
		for j := range tasks {
			run := tasks[j].Produce
			tasks[j].Produce = func(ctx context.Context) ([]byte, error) {
				b, e := run(ctx)
				if e != nil {
					t.Errorf("fixed OCI %s: %v", tasks[j].Key.Engine, e)
				}
				return b, e
			}
			tasks[j].Key.Platform = "linux/amd64"
			tasks[j].Key.Config = digest([]byte("inert-oci-v1"))
			inventoryJSON, e := json.Marshal(a.Packages)
			must(t, e)
			tasks[j].Key.Inventory = digest(inventoryJSON)
			tasks[j].Issued, tasks[j].Expires = pins.Trivy.Updated, until
			tasks[j].Validate = func(k evidencebatch.Key, data []byte) error {
				if k.Engine == "krino" {
					expected, e := json.Marshal(db.Match(a))
					if e != nil || !bytes.Equal(data, expected) {
						return evidencebatch.ErrPartial
					}
					return nil
				}
				if _, e := parseExternal(k, data, a); e != nil {
					return e
				}
				return checkImage(k.Engine, data, cfg, s, pins)
			}
		}
		tasks, err = evidencebatch.ImageTasks(a.ID, "linux/amd64", tasks)
		must(t, err)
		ctx, cancel := context.WithDeadline(t.Context(), until)
		start, c := time.Now(), cpu()
		var batch evidencebatch.Batch
		results, err := batch.Run(ctx, evidencebatch.Budget{CPU: 2000, Memory: 3328, Scratch: 32}, 3, tasks)
		cancel()
		if !time.Now().Before(until) {
			t.Fatal("expired feed")
		}
		if err != evidencebatch.ErrIncomplete || len(results) != 4 || results[3].Status != "unavailable" || tasks[3].Key.Engine != "clair" {
			t.Fatal("missing explicit Clair gap", err)
		}
		for j, r := range results {
			if j != 3 && r.Status != "complete" {
				t.Errorf("unexpected %s failure", tasks[j].Key.Engine)
			}
			t.Logf("oci=%s engine=%s status=%s elapsed_us=%d", a.ID, tasks[j].Key.Engine, r.Status, r.Elapsed.Microseconds())
		}
		t.Logf("inert_image=%s wall_us=%d cpu_us=%d", s.version, time.Since(start).Microseconds(), (cpu() - c).Microseconds())
		reconcile(t, s, a, tasks, results)
	}
}
