package platform

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func database(t *testing.T, user string) *Store {
	t.Helper()
	socket := os.Getenv("KRINO_TEST_SOCKET")
	if socket == "" {
		t.Skip("use scripts/test_platform.sh for disposable PostgreSQL")
	}
	port, err := strconv.ParseUint(os.Getenv("PGPORT"), 10, 16)
	if err != nil || port == 0 {
		t.Fatal("missing lab port")
	}
	s, err := connect(t.Context(), Config{Host: socket, Database: "platform", Port: uint16(port), User: user})
	if err != nil {
		t.Fatal(user, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func TestPostgres(t *testing.T) {
	ctx := t.Context()
	owner := database(t, "migration")
	if err := owner.migrate(ctx, 3); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][3]string{{"app_a", "blue", "manager"}, {"read_a", "blue", "reader"}, {"app_b", "green", "manager"}, {"work_a", "blue", "worker"}, {"work_b", "blue", "worker"}, {"work_c", "green", "worker"}} {
		if err := owner.Enroll(ctx, p[0], p[1], p[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := owner.Enroll(ctx, "app_a", "green", "manager"); err == nil {
		t.Fatal("rebound existing identity")
	}
	a := database(t, "app_a")
	if err := owner.migrate(ctx, 7); err != nil {
		t.Fatal("schema 7", err)
	}
	if _, _, err := a.Ready(ctx); err == nil {
		t.Fatal("old schema marked ready")
	}
	if err := owner.migrate(ctx, 8); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Ready(ctx); err == nil {
		t.Fatal("schema 8 accepted without research migration")
	}
	if err := owner.migrate(ctx, 9); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Ready(ctx); err == nil {
		t.Fatal("schema 9 accepted without queue migration")
	}
	if err := owner.migrate(ctx, 13); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Ready(ctx); err == nil {
		t.Fatal("schema 13 accepted without scanner capacity migration")
	}
	for range 2 {
		if err := owner.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := owner.migrate(ctx, 3); err == nil {
		t.Fatal("downgrade accepted")
	}
	if tenant, kind, err := a.Ready(ctx); err != nil || tenant != "blue" || kind != "manager" {
		t.Fatal(tenant, kind, err)
	}
	if _, err := a.db.ExecContext(ctx, "DELETE FROM krino.audit"); err == nil {
		t.Fatal("runtime can delete audit")
	}
	verifyRenewals(t, a)
	verifySoftware(t, a)
	verifyJobs(t, a)
	t.Run("profiles", func(t *testing.T) { verifyProfiles(t, a) })
	t.Run("mapping", func(t *testing.T) { verifyLinks(t, a) })
	t.Run("scan-capacity", func(t *testing.T) { verifyScanCapacity(t, a) })
	t.Run("scan-queue", func(t *testing.T) { verifyScanQueue(t, a) })
	t.Run("scan-rules", func(t *testing.T) { verifyScanRules(t, a) })
	// Roll back a deliberately altered checksum after confirming the migration gate.
	if _, err := owner.db.ExecContext(ctx, "UPDATE krino.migrations SET checksum=decode('00','hex') WHERE v=2"); err != nil {
		t.Fatal(err)
	}
	if err := owner.Migrate(ctx); err == nil {
		t.Fatal("tampered migration accepted")
	}
	body, _ := ddl.ReadFile("migrations/002.sql")
	sum := sha256.Sum256(body)
	if _, err := owner.db.ExecContext(ctx, "UPDATE krino.migrations SET checksum=$1 WHERE v=2", sum[:]); err != nil {
		t.Fatal(err)
	}
	if err := owner.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
}

const complete = `{"schema":"krino.snapshot/v1","captured_at":"2026-12-13T00:00:00Z","assets":[{"id":"api","application":"billing","kind":"container","expected":["native"],"runs":[{"engine":"native","status":"complete","feed":"demo","version":"fixture","observations":[]}]}]}`

func verifyJobs(t *testing.T, s *Store) {
	ctx := t.Context()
	other := database(t, "app_b")
	reader := database(t, "read_a")
	a := database(t, "work_a")
	b := database(t, "work_b")
	green := database(t, "work_c")
	need := Budget{CPU: 100, Memory: 128, Scratch: 1}
	reg := func(store *Store, capacity Budget) *Worker {
		w, e := store.Register(ctx, capacity)
		if e != nil {
			t.Fatal(e)
		}
		return w
	}
	wa := reg(a, need)
	if _, e := a.Register(ctx, need); e == nil {
		t.Fatal("duplicate worker")
	}
	if _, e := s.Register(ctx, need); e == nil {
		t.Fatal("manager registered")
	}
	if _, e := a.List(ctx, "history", "", 0); e == nil {
		t.Fatal("worker listed all assessments")
	}
	wgreen := reg(green, need)
	r := Request{Source: []byte(complete), Format: "snapshot", Feed: strings.Repeat("a", 64), Need: need, Attempts: 2, Timeout: 60, CacheSeconds: 120}
	submit := func(r Request) Receipt {
		t.Helper()
		v, err := s.Submit(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if _, e := reader.Submit(ctx, r); e == nil {
		t.Fatal("read-only submit")
	}
	id := submit(r).Job
	if ok, e := other.Cancel(ctx, id); e != nil || ok {
		t.Fatal("cross tenant cancel", e)
	}
	if l, e := wgreen.claim(ctx); e != nil || l != nil {
		t.Fatal("foreign job claimed", e)
	}
	wb := reg(b, need)
	type claimed struct {
		worker *Worker
		l      *lease
		err    error
	}
	ch := make(chan claimed, 2)
	for _, worker := range []*Worker{wa, wb} {
		go func() { l, e := worker.claim(ctx); ch <- claimed{worker, l, e} }()
	}
	first, second := <-ch, <-ch
	if first.err != nil || second.err != nil {
		t.Fatal(first.err, second.err)
	}
	if first.l == nil {
		first, second = second, first
	}
	if first.l == nil || first.l.id != id || second.l != nil {
		t.Fatal("concurrent ownership")
	}
	body, p, e := normalize("snapshot", r.Source)
	if e != nil {
		t.Fatal(e)
	}
	if err := second.worker.finish(ctx, first.l, body, p); !errors.Is(err, lost) {
		t.Fatal("foreign publication", err)
	}
	if err := first.worker.finish(ctx, first.l, body, p); err != nil {
		t.Fatal(err)
	}
	if err := first.worker.finish(ctx, first.l, body, p); !errors.Is(err, lost) {
		t.Fatal("duplicate publication", err)
	}
	if got := submit(r); !got.Cached || got.Job != id {
		t.Fatal("cache miss")
	}
	if _, _, e := other.Evidence(ctx, id); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("cross-tenant read", e)
	}
	if records, e := other.List(ctx, "inventory", id, 0); e != nil || string(records) != "[]\n" {
		t.Fatal("cross-tenant inventory", e)
	}
	if records, e := reader.List(ctx, "inventory", id, 0); e != nil || !bytes.Contains(records, []byte("billing")) {
		t.Fatal("inventory missing", e)
	}
	if _, e := reader.List(ctx, "audit", "", 0); e == nil {
		t.Fatal("audit permission")
	}
	r.Feed = strings.Repeat("b", 64)
	next := submit(r)
	if next.Cached {
		t.Fatal("stale feed reused")
	}
	l, e := wa.claim(ctx)
	if e != nil || l == nil {
		t.Fatal("claim", e)
	}
	if ok, e := s.Cancel(ctx, next.Job); !ok || e != nil {
		t.Fatal("cancel", e)
	}
	if err := wa.finish(ctx, l, body, p); !errors.Is(err, lost) {
		t.Fatal("cancelled work published", err)
	}
	r.Need.Memory++
	large := submit(r)
	if l, e := wa.claim(ctx); l != nil || e != nil {
		t.Fatal("resource overcommit", e)
	}
	if ok, e := s.Cancel(ctx, large.Job); !ok || e != nil {
		t.Fatal(e)
	}
	r.Need = need
	r.Source, e = os.ReadFile("../../testdata/workloads.json")
	if e != nil {
		t.Fatal(e)
	}
	partial := submit(r)
	if state, e := wa.Process(ctx); state != "partial" || e != nil {
		t.Fatal(state, e)
	}
	if _, p, e := reader.Evidence(ctx, partial.Job); e != nil || p.Totals.Gaps != 5 {
		t.Fatal("partial coverage", e)
	}
	recoverJob := submit(r)
	if recoverJob.Cached {
		t.Fatal("partial cached")
	}
	stale, e := wa.claim(ctx)
	if e != nil || stale == nil {
		t.Fatal(e)
	}
	if e := wa.Drain(ctx); e != nil {
		t.Fatal(e)
	}
	if l, e := wb.claim(ctx); e != nil || l != nil {
		t.Fatal("backoff skipped", e)
	}
	if e := wa.finish(ctx, stale, body, p); !errors.Is(e, lost) {
		t.Fatal("drained worker", e)
	}
	r.Timeout = 1
	timed := submit(r)
	time.Sleep(2200 * time.Millisecond)
	if state, e := wb.Process(ctx); state != "partial" || e != nil {
		t.Fatal("recovery", state, e)
	}
	if _, _, e := s.Evidence(ctx, recoverJob.Job); e != nil {
		t.Fatal(e)
	}
	r.Timeout = 60
	r.Source = []byte("{}")
	submit(r)
	if state, e := wb.Process(ctx); state != "failed" || e != nil {
		t.Fatal(state, e)
	}
	r.Source, e = os.ReadFile("../../testdata/results.json")
	if e != nil {
		t.Fatal(e)
	}
	r.Format = "results"
	saved := submit(r)
	if state, e := wb.Process(ctx); (state != "partial" && state != "complete") || e != nil {
		t.Fatal(state, e)
	}
	if _, p, e := reader.Evidence(ctx, saved.Job); e != nil || len(p.Findings) == 0 {
		t.Fatal("saved normalization", e)
	}
	// Lose two workers without a drain or a result. Observe the actual DB
	// lease timeout, retry cap, delayed reclaim and stale token fencing.
	r.Format = "snapshot"
	r.Source = []byte(complete)
	r.CacheSeconds = 0
	r.Attempts = 1
	capped := submit(r)
	l, e = wb.claim(ctx)
	if e != nil || l == nil || l.id != capped.Job {
		t.Fatal("no lease", e)
	}
	r.Attempts = 2
	retry := submit(r)
	wa = reg(a, need)
	old, e := wa.claim(ctx)
	if e != nil || old == nil || old.id != retry.Job {
		t.Fatal("no retry lease", e)
	}
	a.Close()
	b.Close()
	time.Sleep(30100 * time.Millisecond)
	if err := s.Reap(ctx); err != nil {
		t.Fatal(err)
	}
	replacement := reg(database(t, "work_a"), need)
	if err := replacement.finish(ctx, old, body, p); !errors.Is(err, lost) {
		t.Fatal("old lease accepted", err)
	}
	time.Sleep(2100 * time.Millisecond)
	if got, err := replacement.Process(ctx); err != nil || got != "complete" {
		t.Fatal(got, err)
	}
	if _, _, err := s.Evidence(ctx, retry.Job); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Evidence(ctx, capped.Job); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("attempts exceeded", err)
	}
	if err := replacement.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	log, e := s.List(ctx, "audit", "", 0)
	if e != nil || bytes.Contains(log, []byte("billing")) {
		t.Fatal("audit data", e)
	}
	for _, event := range []string{"cancelled", "registered", "cache_hit", "failed", "draining", "timed_out", timed.Job} {
		if !bytes.Contains(log, []byte(event)) {
			t.Fatal("missing event", event)
		}
	}
}
