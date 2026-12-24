//go:build linux && amd64

// krino-compare runs only the two pinned, non-executable evaluation archives.
// It has no user-selected target, scanner, URL, feed or command arguments.
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/ingest"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/report"
)

const marker = "krino-inert-marker"
const rule = "KRINO-LAB-0001"
const lineage = "krino-synthetic-only-v1"

type object = map[string]any

type sample struct{ version, archive, manifest, layer string }

var cases = []sample{
	{"1.0.0", "702719b838d0eafda2729ac0d30bc2e800097228670e3ac0b193d0c4d2a9b8de", "sha256:53c35ca1e4583167575db1e525d059a45ccab8f590cefae875de0b387a268cc8", "4baa7f2b7e4c40660166f8ef6d071d1ae5a7881be5d7ecfbbc679c6f373eb586"},
	{"1.0.1", "75099c52f4f61f716d22170f6d18b87111bcd6ab66f759448ba5a08ce062547a", "sha256:61f2994f21fa16dcb30b95584271d31247ab5b99daa900b07f7eacd8fca5081e", "6e044fccdd5b5adcba14c5bd75eefd5bb36a6ae7c2f1ce2351ac09c59a6c4518"},
}

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

type target struct {
	sample
	inventory *asset.Asset
	config    string
	blob      []byte
}

func (s sample) verify(data []byte) (target, error) {
	var t target
	if digest(data) != s.archive {
		return t, errors.New("archive mismatch")
	}
	a, cfg, err := collect.OfflineImage(bytes.NewReader(data), s.manifest)
	if err != nil || a.Partial || len(a.Gaps) != 0 || len(a.Packages) != 1 || a.Packages[0].Name != marker || a.Packages[0].Version != s.version {
		return t, errors.New("inventory mismatch")
	}
	r := tar.NewReader(bytes.NewReader(data))
	for {
		h, e := r.Next()
		if e != nil {
			return t, errors.New("missing layer")
		}
		if h.Name == "blobs/sha256/"+s.layer {
			b, e := io.ReadAll(io.LimitReader(r, 10241))
			if e != nil || digest(b) != s.layer {
				return t, errors.New("invalid layer")
			}
			return target{s, a, cfg, b}, nil
		}
	}
}

type interval struct{ start, end time.Time }

func overlap(windows []interval) time.Duration {
	if len(windows) != 3 && len(windows) != 4 {
		return 0
	}
	start, end := windows[0].start, windows[0].end
	for _, w := range windows {
		if w.start.IsZero() || w.end.IsZero() {
			return 0
		}
		if start.Before(w.start) {
			start = w.start
		}
		if end.After(w.end) {
			end = w.end
		}
	}
	return max(0, end.Sub(start))
}

type limited struct {
	buf  bytes.Buffer
	stop context.CancelFunc
}

func (b *limited) Write(p []byte) (int, error) {
	if len(p) > 1<<20-b.buf.Len() {
		b.stop()
		return 0, errors.New("excessive scanner output")
	}
	return b.buf.Write(p)
}

func process(cmd *exec.Cmd, cancel context.CancelFunc, w *interval, started chan struct{}) ([]byte, error) {
	cmd.Env = []string{"HOME=/tmp", "GOMAXPROCS=1", "GRYPE_DB_CACHE_DIR=/tmp/grype", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_CHECK_FOR_APP_UPDATE=false"}
	out, diag := &limited{stop: cancel}, &limited{stop: cancel}
	cmd.Stdout, cmd.Stderr = out, diag
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	err := cmd.Start()
	if err == nil {
		w.start = time.Now()
	}
	close(started)
	if err != nil {
		return nil, err
	}
	err = cmd.Wait()
	w.end = time.Now()
	return out.buf.Bytes(), err
}

func (t target) binary(ctx context.Context, engine string, w *interval, started chan struct{}) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var cmd *exec.Cmd
	if engine == "trivy" {
		cmd = exec.CommandContext(ctx, "/trivy", "image", "--input", "image.tar", "--cache-dir", "/test-trivy", "--cache-backend", "memory", "--scanners", "vuln", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--disable-telemetry", "--skip-version-check", "--list-all-pkgs", "--format", "json")
	} else {
		cmd = exec.CommandContext(ctx, "/grype", "oci-archive:image.tar", "-o", "json")
	}
	cmd.Dir = "/affected"
	if t.version == cases[1].version {
		cmd.Dir = "/patched"
	}
	out, err := process(cmd, cancel, w, started)
	if err != nil {
		return nil, err
	}
	return out, t.validate(engine, out)
}

func (t target) validate(engine string, data []byte) error {
	var doc struct {
		ArtifactType string
		Metadata     struct{ ImageID string }
		Results      []struct {
			Packages         []struct{ Name, Version string }
			ModifiedFindings []json.RawMessage
		}
		Source struct {
			Target struct{ ImageID, ManifestDigest string }
		}
		Descriptor struct {
			DB struct{ Status struct{ Valid bool } }
		}
		Matches        []json.RawMessage
		IgnoredMatches []json.RawMessage
	}
	bad := errors.New("incomplete or mismatched scanner evidence")
	if json.Unmarshal(data, &doc) != nil {
		return bad
	}
	if engine == "trivy" {
		if doc.ArtifactType != "container_image" || doc.Metadata.ImageID != t.config || len(doc.Results) != 1 || len(doc.Results[0].ModifiedFindings) != 0 || len(doc.Results[0].Packages) != 1 {
			return bad
		}
		p := doc.Results[0].Packages[0]
		if p.Name != marker || p.Version != t.version {
			return bad
		}
	} else if doc.Source.Target.ImageID != t.config || doc.Source.Target.ManifestDigest != t.manifest || !doc.Descriptor.DB.Status.Valid || doc.Matches == nil || len(doc.IgnoredMatches) != 0 {
		return bad
	}
	r, err := ingest.Parse(data, t.inventory)
	if err != nil || r.Engine != engine || r.Version != versions[engine] || r.Unmapped != 0 || len(r.Warnings) != 0 || len(r.Findings) > 1 {
		return bad
	}
	for _, f := range r.Findings {
		if f.RuleID != rule || f.Package == nil || f.Package.Version != t.version || f.Package.PackageID != t.inventory.Packages[0].ID {
			return bad
		}
	}
	return nil
}

var versions = map[string]string{"trivy": "0.77.0", "grype": "0.122.1", "clair": "4.9.0", "krino": "lab-v1"}

// CPU includes this process and reaped children. Separate Clair and
// PostgreSQL services need administrator cgroup counters.
func usage() (cpu time.Duration, selfKiB, maxChildKiB int64, err error) {
	var self, children syscall.Rusage
	if err = syscall.Getrusage(syscall.RUSAGE_SELF, &self); err != nil {
		return
	}
	if err = syscall.Getrusage(syscall.RUSAGE_CHILDREN, &children); err != nil {
		return
	}
	return time.Duration(self.Utime.Nano() + self.Stime.Nano() + children.Utime.Nano() + children.Stime.Nano()), self.Maxrss, children.Maxrss, nil
}

func (t target) compare(ctx context.Context, token string, db *match.DB, issued, expires time.Time) (object, bool, error) {
	var windows [4]interval
	inventory, err := json.Marshal(t.inventory.Packages)
	if err != nil {
		return nil, false, err
	}
	started := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	indexSent := make(chan struct{})
	release := sync.OnceFunc(func() { close(indexSent) })
	var tasks []evidencebatch.Task
	for i, name := range []string{"trivy", "grype", "clair", "krino"} {
		task := evidencebatch.Task{Key: evidencebatch.Key{Subject: t.manifest, Platform: "linux/amd64", Engine: name, Inventory: digest(inventory), Config: digest([]byte("isolated-lab-v1/" + name)), Feed: digest([]byte(lineage)), Version: versions[name]}, Need: evidencebatch.Budget{CPU: 100, Memory: 64}, Timeout: 30 * time.Second}
		if i < 2 {
			task.Need = evidencebatch.Budget{CPU: 900, Memory: 1024, Scratch: 24}
		}
		task.Produce = func(child context.Context) ([]byte, error) {
			switch name {
			case "krino":
				select {
				case <-indexSent:
				case <-child.Done():
					return nil, child.Err()
				}
				windows[3].start = time.Now()
				findings := db.Match(t.inventory)
				windows[3].end = time.Now()
				if err := db.Err(); err != nil {
					return nil, err
				}
				return json.Marshal(findings)
			case "clair":
				defer release()
				// Start indexing once both independent processes have been launched.
				for _, ch := range started {
					select {
					case <-ch:
					case <-child.Done():
						return nil, child.Err()
					}
				}
				return t.clair(child, token, &windows[2], release)
			default:
				return t.binary(child, name, &windows[i], started[i])
			}
		}
		task.Issued, task.Expires = issued, expires
		task.Progress = func(state string) { fmt.Fprintf(os.Stderr, "Synthetic %s %s\n", name, state) }
		task.Validate = func(k evidencebatch.Key, raw []byte) error {
			if k.Inventory != digest(inventory) || k.Subject != t.manifest {
				return evidencebatch.ErrPartial
			}
			if name == "trivy" || name == "grype" {
				return t.validate(name, raw)
			}
			_, err := t.observations(name, raw)
			return err
		}
		tasks = append(tasks, task)
	}
	tasks, err = evidencebatch.ImageTasks(t.manifest, "linux/amd64", tasks)
	if err != nil {
		return nil, false, err
	}
	var batch evidencebatch.Batch
	before, _, _, usageErr := usage()
	results, err := batch.Run(ctx, evidencebatch.Budget{CPU: 2000, Memory: 2304, Scratch: 64}, 4, tasks)
	if err != nil && !errors.Is(err, evidencebatch.ErrIncomplete) {
		return nil, false, err
	}
	if after, self, child, e := usage(); e == nil && usageErr == nil && after >= before {
		fmt.Fprintf(os.Stderr, "Runner + children CPU delta=%s, lifetime peak RSS KiB (runner=%d largest child=%d). Excludes Clair and PostgreSQL.\n", after-before, self, child)
	} else {
		fmt.Fprintln(os.Stderr, "Runner resource measurements unavailable")
	}
	common := overlap(windows[:3])
	four := overlap(windows[:])
	ok := err == nil && common > 0 && four > 0
	var runs []object
	for i, result := range results {
		k := tasks[i].Key
		obs := []report.Observation{}
		run := object{"engine": k.Engine, "status": result.Status, "version": k.Version, "feed": lineage, "lineage": lineage}
		if result.Status == "complete" {
			run["source_sha256"] = digest(result.Evidence)
			obs, err = t.observations(k.Engine, result.Evidence)
			if err != nil {
				return nil, false, err
			}
			if (t.version == cases[0].version && len(obs) != 1) || (t.version == cases[1].version && len(obs) != 0) {
				ok = false
			}
		}
		count := "unknown"
		if result.Status == "complete" {
			count = fmt.Sprint(len(obs))
		}
		fmt.Fprintf(os.Stderr, "Synthetic %s · %s · %s · observations=%s · %d ms\n", t.version, k.Engine, result.Status, count, result.Elapsed.Milliseconds())
		run["observations"] = obs
		runs = append(runs, run)
	}
	fmt.Fprintf(os.Stderr, "Synthetic four-engine common interval (ns): %d; reference inventory sha256=%s\n", four.Nanoseconds(), digest(inventory))
	fmt.Fprintf(os.Stderr, "External engine overlap: %d us\n", common.Microseconds())
	return object{"id": t.manifest, "kind": "container", "application": "Synthetic comparison " + t.version, "expected": []string{"trivy", "grype", "clair", "krino"}, "runs": runs}, ok, nil
}

func run(ctx context.Context) error {
	if len(os.Args) != 1 || os.Getuid() == 0 {
		return errors.New("isolated evaluation only")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	if err != nil || len(raw) == 0 || len(raw) > 1024 || strings.ContainsAny(string(raw), "\r\n") {
		return errors.New("invalid session")
	}
	var fresh struct{ UpdatedAt, NextUpdate time.Time }
	meta, err := os.ReadFile("/test-trivy/db/metadata.json")
	if err != nil || json.Unmarshal(meta, &fresh) != nil || time.Now().Before(fresh.UpdatedAt) || !fresh.NextUpdate.Equal(fresh.UpdatedAt.Add(time.Hour)) || !time.Now().Before(fresh.NextUpdate) {
		return errors.New("expired fixture")
	}
	db, err := match.Load("/test-native", []match.Ecosystem{match.EcoPyPI})
	if err != nil || db.Count != 1 {
		return errors.New("native fixture unavailable")
	}
	importCtx, stopImport := context.WithTimeout(ctx, 20*time.Second)
	_, err = process(exec.CommandContext(importCtx, "/grype", "db", "import", "/lab.tar.gz"), stopImport, &interval{}, make(chan struct{}))
	stopImport()
	if err != nil {
		return errors.New("lab Grype import failed")
	}
	var assets []object
	passed := true
	for i, s := range cases {
		var data []byte
		if i == 0 {
			data, err = os.ReadFile("/affected/image.tar")
		} else {
			data, err = os.ReadFile("/patched/image.tar")
		}
		if err != nil {
			return errors.New("missing input")
		}
		t, err := s.verify(data)
		if err != nil {
			return err
		}
		a, ok, err := t.compare(ctx, string(raw), db, fresh.UpdatedAt, fresh.NextUpdate)
		if err != nil {
			return err
		}
		passed = passed && ok
		assets = append(assets, a)
	}
	if !time.Now().Before(fresh.NextUpdate) {
		return errors.New("expired fixture")
	}
	snapshot, err := json.Marshal(object{"schema": "krino.snapshot/v1", "captured_at": time.Now().UTC(), "assets": assets})
	if err != nil {
		return err
	}
	portfolio, err := report.ReadPortfolio(bytes.NewReader(snapshot), false, "")
	if err != nil {
		return errors.New("invalid comparison report")
	}
	if _, err = os.Stdout.Write(snapshot); err != nil {
		return err
	}
	if !passed || portfolio.Totals.Gaps != 0 || portfolio.Totals.Conflicts != 0 || portfolio.Totals.Instances != 1 || portfolio.Overlap.AllReported != 1 {
		return errors.New("incomplete comparison or unexpected results")
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
