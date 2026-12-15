// Package evidencebatch coordinates bounded, independent producers of offline
// evidence. A Batch is private to one trust scope. It never persists data.
package evidencebatch

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// Key separates immutable subject, engine, configuration and advisory revisions.
// A caller must establish authenticity and freshness before admitting a task.
type Key struct{ Subject, Platform, Engine, Version, Config, Feed, Inventory string }

// Budget uses millicores and MiB. Reservations control admission. The host
// must separately enforce hard resource ceilings on the whole operation.
type Budget struct{ CPU, Memory, Scratch int }

func (b Budget) valid() bool { return b.CPU > 0 && b.Memory > 0 && b.Scratch >= 0 }
func (b Budget) fits(total Budget) bool {
	return b.CPU <= total.CPU && b.Memory <= total.Memory && b.Scratch <= total.Scratch
}
func (b Budget) sub(r Budget) Budget {
	return Budget{b.CPU - r.CPU, b.Memory - r.Memory, b.Scratch - r.Scratch}
}
func (b Budget) add(r Budget) Budget {
	return Budget{b.CPU + r.CPU, b.Memory + r.Memory, b.Scratch + r.Scratch}
}

type Task struct {
	missing bool // reserved for an absent engine, never eligible for cache replay
	Key     Key
	Need    Budget
	Timeout time.Duration
	// Produce must respect cancellation and return only validated complete
	// evidence on success. An empty successful report must still have a body.
	Produce func(context.Context) ([]byte, error)
	// Validate rechecks a fresh or cached body against independently pinned
	// expectations. Partial, stale and invalid bodies never populate the cache.
	Validate func(Key, []byte) error
	// Image producers must declare a verified validity window. Stop is
	// optional cancellation for just this producer. Progress callbacks are
	// serialized on the coordinator and must not block.
	Issued, Expires time.Time
	Stop            context.Context
	Progress        func(string)
}
type Result struct {
	Started, Finished time.Time
	Status            string
	Cached            bool
	Evidence          []byte
	Elapsed           time.Duration
}

var (
	ErrIncomplete  = errors.New("incomplete evidence batch")
	ErrPartial     = errors.New("partial evidence")
	ErrUnsupported = errors.New("unsupported scope")
	ErrStale       = errors.New("stale evidence")
)

func (t Task) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.Stop != nil && t.Stop.Err() != nil {
		return t.Stop.Err()
	}
	if !t.Expires.IsZero() || !t.Issued.IsZero() {
		now := time.Now()
		if t.Issued.IsZero() || now.Before(t.Issued) || !now.Before(t.Expires) {
			return ErrStale
		}
	}
	return nil
}

func (t Task) check(data []byte) error {
	if len(data) == 0 || len(data) > maxBody {
		return errors.New("invalid evidence size")
	}
	if t.Validate != nil {
		return t.Validate(t.Key, bytes.Clone(data))
	}
	return nil
}

const maxBody = 1 << 20

type Batch struct {
	busy  atomic.Bool
	cache map[Key][]byte
}

// Run is fail-independent. Results follow declaration order. Stop admitting
// work on cancellation and join running tasks before releasing their budgets.
func (b *Batch) Run(ctx context.Context, capacity Budget, slots int, tasks []Task) ([]Result, error) {
	if !capacity.valid() || slots < 1 || slots > 16 || len(tasks) == 0 || len(tasks) > 16 || !b.busy.CompareAndSwap(false, true) {
		return nil, errors.New("invalid or busy evidence batch")
	}
	defer b.busy.Store(false)
	if b.cache == nil {
		b.cache = make(map[Key][]byte)
	}
	results := make([]Result, len(tasks))
	seen := map[Key]bool{}
	for i, t := range tasks {
		k := t.Key
		if seen[k] || k.Subject == "" || k.Platform == "" || k.Engine == "" {
			return nil, errors.New("invalid or duplicate task")
		}
		seen[k] = true
		if t.missing && t.Produce == nil {
			results[i].Status = "unavailable"
		} else if k.Inventory != "" && (t.Validate == nil || t.Issued.IsZero() || !t.Issued.Before(t.Expires)) {
			return nil, errors.New("image validation and feed validity required")
		} else if k.Version == "" || k.Config == "" || k.Feed == "" || !t.Need.valid() || t.Timeout <= 0 {
			return nil, errors.New("invalid producer")
		} else if t.Produce == nil {
			results[i].Status = "unavailable"
		} else if !t.Need.fits(capacity) {
			results[i].Status = "insufficient_resources"
		}
	}
	notify := func(i int) {
		if report := tasks[i].Progress; report != nil {
			state := results[i].Status
			if state == "" {
				state = "queued"
			}
			report(state)
		}
	}
	for i := range tasks {
		notify(i)
	}
	type finished struct {
		i      int
		result Result
	}
	done := make(chan finished, slots)
	free := capacity
	active := 0
	for {
		for i, t := range tasks {
			if results[i].Status != "" {
				continue
			}
			if err := t.ready(ctx); err != nil {
				if errors.Is(err, ErrStale) {
					delete(b.cache, t.Key)
				}
				results[i].Status = status(err)
				notify(i)
				continue
			}
			if data, ok := b.cache[t.Key]; ok {
				if err := t.check(data); err != nil {
					delete(b.cache, t.Key)
					results[i].Status = status(err)
					notify(i)
					continue
				}
				if err := t.ready(ctx); err != nil {
					if errors.Is(err, ErrStale) {
						delete(b.cache, t.Key)
					}
					results[i].Status = status(err)
					notify(i)
					continue
				}
				results[i] = Result{Status: "complete", Cached: true, Evidence: bytes.Clone(data)}
				notify(i)
				continue
			}
			if active == slots || !t.Need.fits(free) {
				continue
			}
			active++
			free = free.sub(t.Need)
			results[i].Status = "running"
			notify(i)
			go func() {
				start := time.Now()
				child, cancel := context.WithTimeout(ctx, t.Timeout)
				defer cancel()
				if t.Stop != nil {
					stop := context.AfterFunc(t.Stop, cancel)
					defer stop()
				}
				if !t.Expires.IsZero() {
					var expire context.CancelFunc
					child, expire = context.WithDeadline(child, t.Expires)
					defer expire()
				}
				var data []byte
				err := t.ready(child)
				if err == nil {
					data, err = t.Produce(child)
				}
				if err == nil {
					err = t.check(data)
				}
				if stopped := t.ready(ctx); stopped != nil {
					err = stopped
				} else if child.Err() != nil {
					err = child.Err()
				}
				if err != nil {
					data = nil
				}
				end := time.Now()
				done <- finished{i, Result{Started: start, Finished: end, Status: status(err), Elapsed: end.Sub(start), Evidence: bytes.Clone(data)}}
			}()
		}
		if active == 0 {
			break
		}
		f := <-done
		t := tasks[f.i]
		active--
		free = free.add(t.Need)
		if err := t.ready(ctx); err != nil {
			f.result.Status = status(err)
			f.result.Evidence = nil
		}
		results[f.i] = f.result
		notify(f.i)
		if f.result.Status == "complete" {
			if len(b.cache) == 16 {
				clear(b.cache)
			}
			b.cache[t.Key] = bytes.Clone(f.result.Evidence)
		}
	}
	// A fast result (including a cache hit) may expire while a peer is
	// still running. Recheck the whole set at one common publication time.
	var batchErr error
	now := time.Now()
	for i, r := range results {
		t := tasks[i]
		if r.Status == "complete" && !t.Expires.IsZero() && (now.Before(t.Issued) || !now.Before(t.Expires)) {
			delete(b.cache, t.Key)
			results[i].Status = "stale"
			results[i].Cached = false
			results[i].Evidence = nil
			notify(i)
		}
		if results[i].Status != "complete" {
			batchErr = ErrIncomplete
		}
	}
	return results, batchErr
}
func status(err error) string {
	switch {
	case err == nil:
		return "complete"
	case errors.Is(err, ErrPartial):
		return "partial"
	case errors.Is(err, ErrUnsupported):
		return "unsupported"
	case errors.Is(err, ErrStale):
		return "stale"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed_out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return "failed"
	}
}
