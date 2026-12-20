package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/report"
)

type Budget = evidencebatch.Budget

// SavedRevision identifies the processing policy recorded with a saved job.
func SavedRevision(feed string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("krino.saved-assessment/v1\x00"+feed)))
}

type Request struct {
	Source                          []byte
	Format                          string
	Feed                            string
	Need                            Budget
	Timeout, Attempts, CacheSeconds int
}
type Receipt struct {
	Job    string `json:"job"`
	Cached bool   `json:"cached"`
}

var lost = errors.New("job lease expired, cancelled or superseded")
var corrupt = errors.New("assessment evidence failed verification")

func (s *Store) Submit(ctx context.Context, r Request) (Receipt, error) {
	var result Receipt
	if r.Format == "profiled" {
		p, raw, e := splitProfile(r.Source)
		if e != nil {
			return result, e
		}
		saved, e := s.Profiles(ctx)
		if e != nil {
			return result, e
		}
		for _, profile := range saved {
			if profile.ID != p.ID {
				continue
			}
			expected, e := profile.Bind(raw)
			if e != nil || !bytes.Equal(expected.Source, r.Source) {
				return result, invalid
			}
			e = s.db.QueryRowContext(ctx, "SELECT * FROM krino.submit_profile($1,$2,$3,$4,$5)", r.Source, SavedRevision(expected.Feed), p.CPU, p.Memory, p.Timeout).Scan(&result.Job, &result.Cached)
			return result, e
		}
		return result, invalid
	}
	if len(r.Source) == 0 || len(r.Source) > 4<<20 || r.Format != "snapshot" && r.Format != "results" || len(r.Feed) != 64 {
		return result, invalid
	}
	// Bind reuse to the input bytes, producer contract and caller's verified
	// feed/configuration manifest. Missing evidence is never a cache hit.
	revision := SavedRevision(r.Feed)
	for _, c := range r.Feed {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return result, invalid
		}
	}
	b := r.Need
	err := s.db.QueryRowContext(ctx, "SELECT * FROM krino.submit($1,$2,$3,$4,$5,$6,$7,$8,$9)", r.Source, r.Format, revision, b.CPU, b.Memory, b.Scratch, r.Timeout, r.Attempts, r.CacheSeconds).Scan(&result.Job, &result.Cached)
	if err == nil && result.Cached {
		_, p, e := s.Evidence(ctx, result.Job)
		if e != nil || p.Totals.Gaps != 0 {
			return Receipt{}, corrupt
		}
	}
	return result, err
}

func (s *Store) Cancel(ctx context.Context, id string) (bool, error) {
	var ok bool
	err := s.db.QueryRowContext(ctx, "SELECT krino.cancel_job($1)", id).Scan(&ok)
	return ok, err
}

type Worker struct {
	store *Store
	id    string
}

func (s *Store) Register(ctx context.Context, b Budget) (*Worker, error) {
	var key [16]byte
	rand.Read(key[:])
	id := fmt.Sprintf("%x", key)
	var ok bool
	if err := s.db.QueryRowContext(ctx, "SELECT krino.register($1,$2,$3,$4)", id, b.CPU, b.Memory, b.Scratch).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("worker login in use")
	}
	return &Worker{s, id}, nil
}
func (w *Worker) Drain(ctx context.Context) error {
	_, err := w.store.db.ExecContext(ctx, "SELECT krino.drain($1)", w.id)
	return err
}

type lease struct {
	id, token, format string
	raw, digest       []byte
	remaining         int64
}

func (w *Worker) claim(ctx context.Context) (*lease, error) {
	var l lease
	err := w.store.db.QueryRowContext(ctx, "SELECT * FROM krino.claim($1)", w.id).Scan(&l.id, &l.token, &l.format, &l.raw, &l.digest, &l.remaining)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func normalize(format string, raw []byte) ([]byte, *report.Portfolio, error) {
	return normalizeJob(nil, format, raw)
}
func normalizeJob(ctx context.Context, format string, raw []byte) ([]byte, *report.Portfolio, error) {
	var policy Profile
	var scope report.ResultScope
	if format == "profiled" {
		var e error
		policy, raw, e = splitProfile(raw)
		if e != nil {
			return nil, nil, e
		}
		scope, e = report.SelectScanners(policy.Scanners)
		if e != nil {
			return nil, nil, e
		}
		format = "results"
	}
	output := raw
	if format == "results" {
		var buf bytes.Buffer
		var schedule func([]string, func(int) error) error
		if ctx != nil && policy.ID != "" {
			schedule = func(names []string, parse func(int) error) error {
				return policy.dispatch(ctx, int64(len(raw)), names, parse)
			}
		}
		if _, err := scope.ImportScheduled(bytes.NewReader(raw), &buf, schedule); err != nil {
			return nil, nil, corrupt
		}
		output = buf.Bytes()
	} else if format != "snapshot" {
		return nil, nil, corrupt
	}
	p, err := report.ReadPortfolio(bytes.NewReader(output), false, "")
	if err != nil {
		return nil, nil, corrupt
	}
	if policy.ID != "" && !policy.Accepts(p) {
		return nil, nil, corrupt
	}
	return output, p, nil
}

type asset struct {
	ID          string `json:"id"`
	Application string `json:"application"`
	Kind        string `json:"kind"`
}

func (w *Worker) finish(ctx context.Context, l *lease, data []byte, p *report.Portfolio) error {
	var args = []any{l.id, l.token, nil, nil, nil, nil, nil}
	if p != nil {
		var inventory []asset
		seen := map[string]bool{}
		for _, c := range p.Coverage {
			if !seen[c.Asset] {
				inventory = append(inventory, asset{c.Asset, c.App, c.Kind})
				seen[c.Asset] = true
			}
		}
		if len(inventory) != p.Totals.Assets {
			return corrupt
		}
		b, err := json.Marshal(inventory)
		if err != nil {
			return err
		}
		args[2], args[3], args[4], args[5], args[6] = data, p.Captured, p.Totals.Gaps, p.Totals.Instances, string(b)
	}
	var ok bool
	if err := w.store.db.QueryRowContext(ctx, "SELECT krino.finish($1,$2,$3,$4,$5,$6,$7)", args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return lost
	}
	return nil
}

// Process claims at most one bounded saved assessment. No shell, URL, image or
// scanner invocation is accepted. A late or cancelled result cannot commit.
func (w *Worker) Process(ctx context.Context) (string, error) {
	start := time.Now()
	l, err := w.claim(ctx)
	if err != nil || l == nil {
		return "idle", err
	}
	task, cancel := context.WithDeadline(ctx, start.Add(time.Duration(l.remaining)*time.Millisecond))
	defer cancel()
	if task.Err() != nil {
		return "expired", lost
	}
	hash := sha256.Sum256(l.raw)
	if !bytes.Equal(hash[:], l.digest) {
		return "invalid", corrupt
	}
	data, p, err := normalizeJob(task, l.format, l.raw)
	state := "complete"
	if err != nil {
		state = "failed"
	} else if p.Totals.Gaps > 0 {
		state = "partial"
	}
	if task.Err() != nil {
		return "expired", lost
	}
	if err = w.finish(task, l, data, p); err != nil {
		if errors.Is(err, lost) {
			return "discarded", nil
		}
		return "interrupted", err
	}
	return state, nil
}

// Recompute the normalized snapshot and gap/instance counts on the trusted
// read side before returning any evidence to the console or a cache caller.
func (s *Store) Evidence(ctx context.Context, id string) ([]byte, *report.Portfolio, error) {
	var format string
	var source, body, digest []byte
	var gaps, findings int
	err := s.db.QueryRowContext(ctx, "SELECT * FROM krino.evidence($1)", id).Scan(&format, &source, &body, &digest, &gaps, &findings)
	if err != nil {
		return nil, nil, err
	}
	hash := sha256.Sum256(body)
	got, p, err := normalize(format, source)
	if err != nil || !bytes.Equal(hash[:], digest) || !bytes.Equal(body, got) || p.Totals.Gaps != gaps || p.Totals.Instances != findings {
		return nil, nil, corrupt
	}
	return body, p, nil
}

func (s *Store) List(ctx context.Context, kind, id string, after int64) ([]byte, error) {
	var rows *sql.Rows
	var err error
	switch kind {
	case "registry-pair":
		if !streamLabel.MatchString(id) {
			return nil, invalid
		}
		// Compare adjacent observations only, including failures. An older
		// successful poll cannot stand in for a partial observation.
		rows, err = s.db.QueryContext(ctx, "SELECT entry FROM krino.registry_history($1) AS pair(entry) ORDER BY (entry->>'seq')::bigint DESC LIMIT 2", id)
	case "registries":
		rows, err = s.db.QueryContext(ctx, "SELECT * FROM krino.registry_history($1)", id)
	case "streams":
		rows, err = s.db.QueryContext(ctx, "SELECT * FROM krino.stream_status()")
	case "history":
		rows, err = s.db.QueryContext(ctx, "SELECT * FROM krino.history()")
	case "fleet":
		rows, err = s.db.QueryContext(ctx, "SELECT * FROM krino.fleet()")
	case "inventory":
		rows, err = s.db.QueryContext(ctx, "SELECT * FROM krino.assets($1)", id)
	case "audit":
		rows, err = s.db.QueryContext(ctx, "SELECT * FROM krino.events($1)", after)
	default:
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var b bytes.Buffer
	b.WriteByte('[')
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.Write(raw)
		if b.Len() > 4<<20 {
			return nil, invalid
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	b.WriteString("]\n")
	return b.Bytes(), nil
}

func (s *Store) Reap(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "SELECT krino.reap()")
	return err
}
