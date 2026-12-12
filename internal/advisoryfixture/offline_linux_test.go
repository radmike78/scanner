//go:build linux && amd64

package advisoryfixture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/asset"
)

type bounded struct {
	buf  bytes.Buffer
	stop context.CancelFunc
}

func (w *bounded) Write(p []byte) (int, error) {
	if len(p) > 1<<20-w.buf.Len() {
		w.stop()
		return 0, errors.New("fixture output too large")
	}
	return w.buf.Write(p)
}

// Only called inside the read-only, offline test image with pinned
// executables, databases and two package-free JSON documents.
func externalTask(engine string, s sample, a *asset.Asset, pins feedLock) evidencebatch.Task {
	path := "/testdata/" + s.version + ".json"
	k := evidencebatch.Key{Subject: a.ID, Platform: "metadata", Config: "offline-cdx-v1", Engine: engine}
	var args []string
	switch engine {
	case "trivy":
		k.Feed = pins.Trivy.Archive
		k.Version = "0.77.0"
		args = []string{"sbom", "--cache-dir", "/trivy-data", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--disable-telemetry", "--skip-version-check", "--format", "json", path}
	case "grype":
		k.Feed = pins.Grype.Archive
		k.Version = "0.122.1"
		args = []string{"sbom:" + path, "-o", "json"}
	default:
		panic("unknown fixture engine")
	}
	return evidencebatch.Task{Key: k, Need: evidencebatch.Budget{CPU: 900, Memory: 1536, Scratch: 16}, Timeout: 30 * time.Second, Produce: func(ctx context.Context) ([]byte, error) {
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		cmd := exec.CommandContext(child, "/"+engine, args...)
		cmd.Env = []string{"HOME=/tmp", "GOMAXPROCS=1", "GRYPE_DB_CACHE_DIR=/grype-data", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = time.Second
		out, diag := &bounded{stop: cancel}, &bounded{stop: cancel}
		cmd.Stdout, cmd.Stderr = out, diag
		if err := cmd.Run(); err != nil {
			return nil, err
		}
		raw := out.buf.Bytes()
		if _, err := parseExternal(k, raw, a); err != nil {
			return nil, err
		}
		if engine == "grype" {
			var doc struct {
				Descriptor struct {
					DB struct {
						Status struct {
							Valid bool
							Built string
						}
					}
				}
				Source struct{ Type, Target string }
			}
			if json.Unmarshal(raw, &doc) != nil || !doc.Descriptor.DB.Status.Valid || doc.Descriptor.DB.Status.Built != pins.Grype.Updated || doc.Source.Type != "sbom-file" || doc.Source.Target != path {
				return nil, errors.New("wrong Grype data")
			}
		} else {
			var doc struct {
				ArtifactName, ArtifactType string
				Results                    []struct {
					Packages []struct{ Name, Version string }
				}
			}
			if json.Unmarshal(raw, &doc) != nil || doc.ArtifactName != path || doc.ArtifactType != "cyclonedx" || len(doc.Results) != 1 || len(doc.Results[0].Packages) != 1 || doc.Results[0].Packages[0].Name != "minimist" || doc.Results[0].Packages[0].Version != s.version {
				return nil, errors.New("wrong Trivy inventory")
			}
		}
		return raw, nil
	}}
}

func cpu() time.Duration {
	var total time.Duration
	for _, who := range []int{syscall.RUSAGE_SELF, syscall.RUSAGE_CHILDREN} {
		var r syscall.Rusage
		if err := syscall.Getrusage(who, &r); err != nil {
			panic(err)
		}
		total += time.Duration(r.Utime.Nano() + r.Stime.Nano())
	}
	return total
}

func TestOutputBoundary(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &bounded{stop: cancel}
	if _, err := io.Copy(w, io.LimitReader(strings.NewReader(strings.Repeat("a", 1<<20+1)), 1<<20+1)); err == nil || ctx.Err() == nil || w.buf.Len() > 1<<20 {
		t.Fatal("oversized output accepted")
	}
}

func TestOfflinePair(t *testing.T) {
	if os.Getenv("KRINO_FIXED_PAIR") != "1" {
		t.Skip("private offline fixture job")
	}
	if os.Geteuid() == 0 {
		t.Fatal("non-root required")
	}
	interfaces, err := net.Interfaces()
	must(t, err)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			t.Fatal("requires network isolation")
		}
	}
	var stat syscall.Statfs_t
	for _, path := range []string{"/", "/testdata", "/trivy-data", "/grype-data"} {
		must(t, syscall.Statfs(path, &stat))
		if stat.Flags&1 == 0 {
			t.Fatal("requires read-only inputs")
		}
	}
	var pins feedLock
	must(t, json.Unmarshal(locked, &pins))
	meta, err := os.ReadFile("/trivy-data/db/metadata.json")
	must(t, err)
	var fresh struct{ NextUpdate, UpdatedAt time.Time }
	must(t, json.Unmarshal(meta, &fresh))
	if digest(meta) != pins.Trivy.Metadata || !fresh.UpdatedAt.Equal(pins.Trivy.Updated) || !fresh.NextUpdate.Equal(pins.Trivy.Expires) || fresh.UpdatedAt.After(time.Now()) || !time.Now().Before(fresh.NextUpdate) {
		t.Fatal("Trivy fixture snapshot stale or changed, review and repin both snapshots")
	}
	db := loadDB(t)
	for i, s := range samples {
		a := s.inventory(t)
		tasks := []evidencebatch.Task{externalTask("trivy", s, a, pins), externalTask("grype", s, a, pins), native(a, db)}
		// Counterbalance order. Cold means no result cache, not a cold OS.
		for _, slots := range [][]int{{1, 3}, {3, 1}}[i] {
			var b evidencebatch.Batch
			var first []evidencebatch.Result
			for _, warm := range []bool{false, true} {
				start, c := time.Now(), cpu()
				results, err := b.Run(t.Context(), evidencebatch.Budget{CPU: 2000, Memory: 3328, Scratch: 32}, slots, tasks)
				elapsed, used := time.Since(start), cpu()-c
				if len(results) != len(tasks) {
					t.Fatal("incomplete batch")
				}
				for j, r := range results {
					if r.Status != "complete" {
						t.Errorf("%s status %s", tasks[j].Key.Engine, r.Status)
					}
					if r.Cached != warm || (warm && !bytes.Equal(first[j].Evidence, r.Evidence)) {
						t.Fatal("result replay changed")
					}
				}
				t.Logf("metadata=%s slots=%d cached=%t wall_us=%d cpu_us=%d trivy_us=%d grype_us=%d native_us=%d", s.version, slots, warm, elapsed.Microseconds(), used.Microseconds(), results[0].Elapsed.Microseconds(), results[1].Elapsed.Microseconds(), results[2].Elapsed.Microseconds())
				if !warm {
					first = results
					reconcile(t, s, a, tasks, results)
				}
				must(t, err)
			}
		}
	}
	if data, err := os.ReadFile("/sys/fs/cgroup/memory.peak"); err == nil {
		t.Logf("container_peak_bytes=%s", strings.TrimSpace(string(data)))
	}
}
