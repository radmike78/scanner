package enginecheck

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

func testOptions(t *testing.T) Options {
	return Options{Dir: t.TempDir(), Parallel: 2, MemoryMiB: 5120, ScratchMiB: 2, CPUSeconds: 5, Timeout: time.Second, Rounds: 1}
}

func TestSlots(t *testing.T) {
	before := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(before)
	o := testOptions(t)
	o.Parallel = 4
	for _, b := range []struct{ memory, scratch, want int }{{5120, 4, 2}, {5120, 1, 1}, {10240, 4, 4}, {2048, 4, 0}, {10240, 0, 0}} {
		o.MemoryMiB, o.ScratchMiB = b.memory, b.scratch
		if n, err := o.slots(); n != b.want || (err != nil) != (b.want == 0) {
			t.Fatal(b, n, err)
		}
	}
	o = testOptions(t)
	for _, change := range []func(*Options){
		func(x *Options) { x.Dir = "." }, func(x *Options) { x.Rounds = 21 }, func(x *Options) { x.Timeout = 0 },
		func(x *Options) { x.Parallel = 0 }, func(x *Options) { x.Parallel = 5 }, func(x *Options) { x.CPUSeconds = 0 },
	} {
		bad := o
		change(&bad)
		if _, err := bad.slots(); err == nil {
			t.Fatal("accepted invalid budget")
		}
	}
}

func TestOverlapAndFailure(t *testing.T) {
	before := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(before)
	started := make(chan string, 3)
	release := make(chan struct{})
	o := testOptions(t)
	o.Timeout = 3 * time.Second
	var progress []string
	o.Progress = func(r Result) { progress = append(progress, r.State) }
	checks := make([]probe, 3)
	for i, name := range []string{"first", "second", "third"} {
		checks[i].spec.name = name
	}
	type outcome struct {
		s   Summary
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		s, err := schedule(context.Background(), o, checks, func(ctx context.Context, _ Options, p *probe, _ *Result) string {
			started <- p.spec.name
			select {
			case <-release:
			case <-ctx.Done():
				return "timed_out"
			}
			if p.spec.name == "first" {
				return "failed"
			}
			return "version_verified"
		})
		done <- outcome{s, err}
	}()
	for i := 0; i < 2; i++ {
		select {
		case name := <-started:
			if name == "third" {
				t.Fatal("exceeded capacity")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("checks did not overlap")
		}
	}
	close(release)
	result := <-done
	if result.err == nil || result.s.Peak != 2 || len(progress) != 9 || len(result.s.Results) != 3 ||
		result.s.Results[0].State != "failed" || result.s.Results[2].State != "version_verified" {
		t.Fatal(result, progress)
	}
}

func TestCancellationAndDeadline(t *testing.T) {
	o := testOptions(t)
	o.Parallel = 1
	o.Rounds = 3
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s, err := schedule(ctx, o, make([]probe, 4), func(ctx context.Context, _ Options, _ *probe, r *Result) string {
		calls++
		cancel()
		<-ctx.Done()
		r.Version = "misleading"
		return "version_verified"
	})
	if !errors.Is(err, context.Canceled) || calls != 1 || len(s.Results) != 4 {
		t.Fatal(err, s)
	}
	for _, r := range s.Results {
		if r.State != "cancelled" || r.Version != "" {
			t.Fatal(r)
		}
	}
	o.Rounds = 1
	o.Timeout = time.Millisecond
	s, err = schedule(context.Background(), o, make([]probe, 1), func(ctx context.Context, _ Options, _ *probe, _ *Result) string {
		<-ctx.Done()
		return "version_verified"
	})
	if err == nil || s.Results[0].State != "timed_out" {
		t.Fatal(s, err)
	}
}
