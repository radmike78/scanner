package evidencebatch

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func task(name string) Task {
	return Task{Key: Key{"subject", "platform", name, "version", "config", "feed", ""}, Need: Budget{500, 10, 1}, Timeout: time.Second, Produce: func(context.Context) ([]byte, error) { return []byte("evidence"), nil }}
}
func TestBudgetAndPartial(t *testing.T) {
	var b Batch
	limit := Budget{1000, 20, 2}
	list := []Task{task("a"), task("b"), task("c"), task("d"), task("e"), task("f")}
	var count, peak atomic.Int32
	gate := make(chan struct{})
	for i := range 2 {
		list[i].Produce = func(ctx context.Context) ([]byte, error) {
			n := count.Add(1)
			defer count.Add(-1)
			if n == 2 {
				peak.Store(n)
				close(gate)
			}
			select {
			case <-gate:
				return []byte("ok"), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	list[2].Need.Memory = 21
	list[3].Produce = nil
	list[4].Produce = func(context.Context) ([]byte, error) { return []byte("partial"), errors.New("failed") }
	list[5].Timeout = time.Millisecond
	list[5].Produce = func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return []byte("late"), nil }
	out, err := b.Run(t.Context(), limit, 3, list)
	if err == nil || peak.Load() != 2 {
		t.Fatal(out, err)
	}
	for i, want := range []string{"complete", "complete", "insufficient_resources", "unavailable", "failed", "timed_out"} {
		if out[i].Status != want || (i >= 2 && out[i].Evidence != nil) {
			t.Fatal(out)
		}
	}
	r, err := b.Run(t.Context(), limit, 1, []Task{task("e"), task("f")})
	if err != nil || r[0].Cached || r[1].Cached {
		t.Fatal("failure reused")
	}
}
func TestCancelled(t *testing.T) {
	var b Batch
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	list := []Task{task("first"), task("queued")}
	list[0].Produce = func(ctx context.Context) ([]byte, error) { stop(); return []byte("late"), nil }
	list[1].Produce = func(context.Context) ([]byte, error) { t.Error("queued work started"); return nil, nil }
	out, err := b.Run(ctx, Budget{1000, 20, 2}, 1, list)
	if err == nil || out[0].Status != "cancelled" || out[1].Status != "cancelled" || out[0].Evidence != nil {
		t.Fatal(out, err)
	}
}
func TestCacheIdentityAndOwnership(t *testing.T) {
	var b Batch
	run := func(k Key, cached bool) {
		job := task("a")
		job.Key = k
		r, err := b.Run(t.Context(), job.Need, 1, []Task{job})
		if err != nil || r[0].Cached != cached || string(r[0].Evidence) != "evidence" {
			t.Fatal(k, r, err)
		}
		r[0].Evidence[0] = '!'
	}
	k := task("a").Key
	run(k, false)
	run(k, true)
	run(k, true)
	for _, field := range []*string{&k.Feed, &k.Subject, &k.Platform, &k.Version, &k.Engine, &k.Config} {
		*field += "2"
		run(k, false)
	}
}

func TestAdmissionLimits(t *testing.T) {
	var b Batch
	job := task("a")
	for _, size := range []int{0, maxBody + 1} {
		job.Produce = func(context.Context) ([]byte, error) { return make([]byte, size), nil }
		r, err := b.Run(t.Context(), job.Need, 1, []Task{job})
		if err == nil || r[0].Status != "failed" || r[0].Evidence != nil {
			t.Fatal("invalid payload retained")
		}
	}
	if _, err := b.Run(t.Context(), job.Need, 1, []Task{job, job}); err == nil {
		t.Fatal("duplicate accepted")
	}
	job.Key.Feed = ""
	if _, err := b.Run(t.Context(), job.Need, 1, []Task{job}); err == nil {
		t.Fatal("missing feed accepted")
	}
}

func TestInvalidBodiesNeverLookComplete(t *testing.T) {
	var b Batch
	for _, tc := range []struct {
		err   error
		state string
	}{{ErrPartial, "partial"}, {ErrStale, "stale"}, {ErrUnsupported, "unsupported"}} {
		job := task("engine")
		job.Validate = func(Key, []byte) error { return tc.err }
		results, err := b.Run(t.Context(), job.Need, 1, []Task{job})
		if !errors.Is(err, ErrIncomplete) || results[0].Status != tc.state || results[0].Cached || results[0].Evidence != nil || results[0].Started.IsZero() || results[0].Finished.Before(results[0].Started) {
			t.Fatal(results, err)
		}
	}
}

func TestProducerLifecycle(t *testing.T) {
	var b Batch
	first, other := task("first"), task("other")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first.Stop = ctx
	states := ""
	first.Progress = func(state string) { states += "/" + state }
	first.Produce = func(ctx context.Context) ([]byte, error) { cancel(); <-ctx.Done(); return []byte("late"), nil }
	out, err := b.Run(t.Context(), first.Need, 1, []Task{first, other})
	if !errors.Is(err, ErrIncomplete) || states != "/queued/running/cancelled" || out[0].Evidence != nil || out[1].Status != "complete" {
		t.Fatal(states, out, err)
	}
	other.Issued = time.Now().Add(-time.Hour)
	other.Expires = time.Now().Add(-time.Minute)
	out, err = b.Run(t.Context(), other.Need, 1, []Task{other})
	if !errors.Is(err, ErrIncomplete) || out[0].Status != "stale" || out[0].Cached || out[0].Evidence != nil {
		t.Fatal(out, err)
	}
}

func TestEarlierCacheHitExpiresBeforeBatchPublication(t *testing.T) {
	var b Batch
	first, other := task("cached"), task("slow")
	if _, err := b.Run(t.Context(), first.Need, 1, []Task{first}); err != nil {
		t.Fatal(err)
	}
	first.Issued = time.Now().Add(-time.Minute)
	first.Expires = time.Now().Add(100 * time.Millisecond)
	other.Produce = func(context.Context) ([]byte, error) {
		time.Sleep(time.Until(first.Expires))
		return []byte("current"), nil
	}
	out, err := b.Run(t.Context(), first.Need, 1, []Task{first, other})
	if !errors.Is(err, ErrIncomplete) || out[0].Status != "stale" || out[0].Cached || out[0].Evidence != nil || out[1].Status != "complete" {
		t.Fatal(out, err)
	}
	first.Expires = time.Now().Add(time.Minute)
	out, err = b.Run(t.Context(), first.Need, 1, []Task{first})
	if err != nil || out[0].Cached {
		t.Fatal("expired record retained", out, err)
	}
}
