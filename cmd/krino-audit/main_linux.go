// Command krino-audit compares approved, inert OCI archives with offline
// package advisories. No registry credentials, shell or workload execution.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/internal/fileguard"
	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/report"
)

type approval struct {
	Basis     string               `json:"basis,omitempty"`
	Grype     report.GrypeSnapshot `json:"grype_snapshot,omitzero"`
	Issued    time.Time            `json:"issued"`
	Expires   time.Time            `json:"expires"`
	Digest    string               `json:"sha256"`
	Metadata  string               `json:"metadata,omitempty"`
	Ecosystem string               `json:"ecosystem,omitempty"`
}
type policy struct {
	Limits  ocilimits.Policy    `json:"limits,omitzero"`
	Tenant  string              `json:"tenant"`
	Expires time.Time           `json:"expires"`
	Images  []audit.Image       `json:"images"`
	Feeds   map[string]approval `json:"feeds"`
}
type worker struct {
	rejectedReaders map[string]bool
	limits          ocilimits.Policy
	relay           string
	root            string
	catalog         audit.Catalog
	feeds           map[string]approval
	busy            chan struct{}
}
type subject struct {
	image     audit.Image
	file      string
	inventory *asset.Asset
	config    string
}

var invalid = errors.New("unverified assessment input")

func hash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func bounded(r io.Reader, limit int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, invalid
	}
	return b, nil
}
func read(path string, limit int64) ([]byte, error) {
	f, e := fileguard.Open(path, limit, false)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, invalid
	}
	return bounded(f, limit)
}
func load(root, pin string, now time.Time) (*worker, error) {
	raw, e := read(filepath.Join(root, "policy.json"), 64<<10)
	var p policy
	if e != nil || hash(raw) != pin || json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil || !p.Limits.Valid() || p.Tenant != "local" || !now.Before(p.Expires) || p.Expires.After(now.Add(24*time.Hour)) || len(p.Images) < 1 || len(p.Images) > 32 {
		return nil, invalid
	}
	cat := audit.Catalog{Identities: map[string]audit.FeedIdentity{}, Policy: pin, Expires: p.Expires, Images: p.Images, Feeds: map[string]time.Time{}}
	seen := map[string]bool{}
	for _, img := range p.Images {
		if !img.Valid() || seen[img.Digest] {
			return nil, invalid
		}
		seen[img.Digest] = true
	}
	for name, f := range p.Feeds {
		if f.Grype.DatabaseBudget(name, versions[name], f.Digest, f.Issued, f.Expires) == 0 || (f.Grype.Bytes != 0 && f.Grype.Scope != p.Tenant) || versions[name] == "" || !audit.Pin.MatchString(f.Digest) || f.Issued.IsZero() || f.Issued.After(now) || !f.Expires.After(f.Issued) || f.Expires.Sub(f.Issued) > 24*time.Hour {
			return nil, invalid
		}
		entry := audit.FeedIdentity{Reader: versions[name], Digest: f.Digest, Issued: f.Issued, Basis: f.Basis}
		if !entry.Valid(f.Expires) {
			return nil, invalid
		}
		cat.Identities[name] = entry
		cat.Feeds[name] = f.Expires
	}
	return &worker{rejectedReaders: readerPins(root, p.Feeds), relay: registry.RelaySocket, root: root, catalog: cat, feeds: p.Feeds, busy: make(chan struct{}, 1), limits: p.Limits}, nil
}
func (w *worker) prepare(ctx context.Context, s audit.Selection, notify func(string)) (subject, error) {
	if !s.Valid() || s.Policy != w.catalog.Policy || !slices.Contains(w.catalog.Images, s.Image) || !time.Now().Before(w.catalog.Expires) {
		return subject{}, invalid
	}
	dir, e := os.MkdirTemp("", "audit-")
	if e != nil {
		return subject{}, invalid
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(dir)
		}
	}()
	root, e := os.OpenRoot(dir)
	if e != nil {
		return subject{}, invalid
	}
	defer root.Close()
	f, e := root.OpenFile("image.tar", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return subject{}, invalid
	}
	defer f.Close()
	limit := w.limits.Archive()
	if s.Image.Remote() {
		notify("acquiring")
		if receiveArchive(ctx, w.relay, s, f, limit) != nil {
			notify("transfer_failed")
			return subject{}, invalid
		}
	} else {
		src, e := fileguard.Open(filepath.Join(w.root, s.Image.Digest[7:]+".tar"), limit, false)
		if e != nil {
			return subject{}, invalid
		}
		defer src.Close()
		if copyArchive(ctx, f, src, limit) != nil {
			return subject{}, invalid
		}
	}
	info, e := f.Stat()
	if e != nil || ctx.Err() != nil || !time.Now().Before(w.catalog.Expires) {
		return subject{}, invalid
	}
	notify("inventory")
	a, c, e := collect.OfflineFile(ctx, f, info.Size(), s.Image.Digest, s.Image.Platform, w.limits)
	if e != nil || ctx.Err() != nil || !time.Now().Before(w.catalog.Expires) || len(a.Packages) == 0 || len(a.Packages) > 10000 {
		return subject{}, invalid
	}
	keep = true
	return subject{s.Image, filepath.Join(dir, "image.tar"), a, c}, nil
}

func (w *worker) run(ctx context.Context, s audit.Selection, emit func(audit.Event)) (*audit.Result, error) {
	start := time.Now().UTC()
	a, e := w.prepare(ctx, s, func(state string) {
		emit(audit.Event{State: state})
	})
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(filepath.Dir(a.file))
	packages, e := json.Marshal(a.inventory.Packages, json.Deterministic(true))
	if e != nil || len(packages) > 4<<20 {
		return nil, invalid
	}
	result := &audit.Result{Request: s, Started: start, Inventory: hash(packages), Originals: [][]byte{packages}, Expires: w.catalog.Expires}
	var producers []evidencebatch.Task
	for _, name := range s.Engines {
		f, ok := w.feeds[name]
		if !ok {
			continue
		}
		k := evidencebatch.Key{Engine: name, Subject: s.Image.Digest, Platform: s.Image.Platform, Feed: f.Digest, Version: versions[name], Inventory: result.Inventory, Config: s.Policy}
		t := evidencebatch.Task{Key: k, Issued: f.Issued, Expires: f.Expires, Need: evidencebatch.Budget{CPU: 500, Memory: 768, Scratch: 128}, Timeout: 120 * time.Second}
		t.Produce = func(child context.Context) ([]byte, error) { return a.execute(child, w.root, name, f) }
		t.Validate = func(got evidencebatch.Key, b []byte) error {
			if got != k {
				return invalid
			}
			_, e := a.interpret(name, b)
			return e
		}
		producers = append(producers, t)
	}
	all, e := evidencebatch.ImageTasks(s.Image.Digest, s.Image.Platform, producers)
	if e != nil {
		return nil, e
	}
	var tasks []evidencebatch.Task
	for _, name := range s.Engines {
		for _, t := range all {
			if t.Key.Engine == name {
				t.Progress = func(state string) {
					if state == "complete" {
						state = "partial"
					}
					emit(audit.Event{Engine: name, State: state})
				}
				tasks = append(tasks, t)
			}
		}
	}
	slots := 1
	if s.Mode == "concurrent" {
		slots = len(tasks)
	}
	var batch evidencebatch.Batch
	info, err := os.Stat(a.file)
	if err != nil {
		return nil, invalid
	}
	reserved := (info.Size() + (1 << 20) - 1) >> 20
	maximum := evidencebatch.Budget{CPU: 2000, Memory: 3072, Scratch: 512 - int(max(0, reserved-64))}
	var outcomes []evidencebatch.Result
	if s.Mode == "adaptive" {
		outcomes, _, e = batch.RunAdaptive(ctx, maximum, len(tasks), info.Size(), tasks)
	} else {
		outcomes, e = batch.Run(ctx, maximum, slots, tasks)
	}
	if (e != nil && !errors.Is(e, evidencebatch.ErrIncomplete)) || ctx.Err() != nil {
		return nil, invalid
	}
	result.Finished = time.Now().UTC()
	for i, x := range outcomes {
		k := tasks[i].Key
		run := audit.Run{Engine: k.Engine, Status: x.Status, Version: k.Version, Feed: k.Feed}
		if x.Status == "partial" {
			run.Status = "failed"
		} // No validated payload to retain.
		if x.Status == "complete" {
			run.Observations, e = a.interpret(k.Engine, x.Evidence)
			if e != nil {
				return nil, e
			}
			run.Status = "partial"
			run.Source = hash(x.Evidence)
			result.Originals = append(result.Originals, x.Evidence)
			if tasks[i].Expires.Before(result.Expires) {
				result.Expires = tasks[i].Expires
			}
		}
		result.Runs = append(result.Runs, run)
	}
	if _, err := result.Snapshot(s, start, time.Now()); err != nil {
		return nil, err
	}
	return result, nil
}

func (w *worker) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	if !time.Now().Before(w.catalog.Expires) {
		http.Error(out, "expired", 403)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/catalog" {
		catalog := w.catalog
		catalog.MediaIssues = w.mediaIssues()
		raw, _ := json.Marshal(catalog)
		_, _ = out.Write(raw)
		return
	}
	if r.Method != "POST" || r.URL.Path != "/run" {
		http.NotFound(out, r)
		return
	}
	select {
	case w.busy <- struct{}{}:
		defer func() { <-w.busy }()
	default:
		http.Error(out, "busy", 409)
		return
	}
	var s audit.Selection
	raw, e := bounded(r.Body, 4096)
	if e != nil || json.Unmarshal(raw, &s, json.RejectUnknownMembers(true)) != nil {
		http.Error(out, "invalid", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	emit := func(ev audit.Event) {
		b, e := json.Marshal(ev)
		if e != nil {
			cancel()
			return
		}
		if _, e = out.Write(append(b, '\n')); e != nil {
			cancel()
			return
		}
		if http.NewResponseController(out).Flush() != nil {
			cancel()
		}
	}
	result, e := w.run(ctx, s, emit)
	if e == nil {
		emit(audit.Event{Result: result})
		if r.Header.Get("X-Krino-Originals") == "v1" {
			for _, object := range result.Originals {
				if ctx.Err() != nil || json.MarshalWrite(out, object) != nil {
					return
				}
				if _, err := out.Write([]byte{'\n'}); err != nil {
					return
				}
			}
		}
	}
}

func serve() error {
	w, e := load("/approved", os.Getenv("KRINO_AUDIT_PIN"), time.Now())
	if e != nil || os.Getuid() == 0 {
		return invalid
	}
	if os.MkdirAll(filepath.Dir(audit.Socket), 0700) != nil {
		return invalid
	}
	if st, e := os.Lstat(audit.Socket); e == nil && st.Mode()&os.ModeSocket != 0 {
		if os.Remove(audit.Socket) != nil {
			return invalid
		}
	}
	l, e := net.Listen("unix", audit.Socket)
	if e != nil {
		return invalid
	}
	defer l.Close()
	srv := http.Server{Handler: w, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 165 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096}
	return srv.Serve(l)
}
func main() {
	if serve() != nil {
		log.Fatal("Offline audit worker unavailable. Check authorization, mounts and limits.")
	}
}
