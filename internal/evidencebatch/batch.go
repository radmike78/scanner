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
		} else if k.Version == "" || k.Config == "" || k.Feed == "" || !t.Need.valid() || t.Timeout <= 0 {
			return nil, errors.New("invalid producer")
		} else if t.Produce == nil {
			results[i].Status = "unavailable"
		} else if !t.Need.fits(capacity) {
			results[i].Status = "insufficient_resources"
		}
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
			if ctx.Err() != nil {
				results[i].Status = status(ctx.Err())
				continue
			}
			if data, ok := b.cache[t.Key]; ok {
				if err := t.check(data); err != nil {
					delete(b.cache, t.Key)
					results[i].Status = status(err)
					continue
				}
				if ctx.Err() != nil {
					results[i].Status = status(ctx.Err())
					continue
				}
				results[i] = Result{Status: "complete", Cached: true, Evidence: bytes.Clone(data)}
				continue
			}
			if active == slots || !t.Need.fits(free) {
				continue
			}
			active++
			free = free.sub(t.Need)
			results[i].Status = "running"
			go func() {
				start := time.Now()
				child, cancel := context.WithTimeout(ctx, t.Timeout)
				defer cancel()
				var data []byte
				err := child.Err()
				if err == nil {
					data, err = t.Produce(child)
				}
				if err == nil {
					err = t.check(data)
				}
				if child.Err() != nil {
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
		results[f.i] = f.result
		if f.result.Status == "complete" {
			if len(b.cache) == 16 {
				clear(b.cache)
			}
			b.cache[t.Key] = bytes.Clone(f.result.Evidence)
		}
	}
	for _, r := range results {
		if r.Status != "complete" {
			return results, ErrIncomplete
		}
	}
	return results, nil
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
