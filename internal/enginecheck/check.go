// Package enginecheck tests the local installation of a fixed set of tools.
// It does not accept target, command or argument overrides.
package enginecheck

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"time"
)

const (
	// Reserve space for all four immutable binary images in the parent,
	// plus one private read-only copy per executing sandbox.
	imagesMiB  = 512
	addressMiB = 2048
	maxToolMiB = 192
	scratchMiB = 1
)

type Options struct {
	Dir        string
	Parallel   int
	MemoryMiB  int
	ScratchMiB int
	CPUSeconds int
	Timeout    time.Duration
	Rounds     int
	// Progress is called serially for queued, running and terminal events.
	Progress func(Result)
}

type Result struct {
	Tool     string        `json:"tool"`
	Round    int           `json:"round"`
	State    string        `json:"state"`
	Version  string        `json:"version,omitempty"`
	SHA256   string        `json:"executable_sha256,omitempty"`
	Cached   bool          `json:"reused_verified_bytes"`
	Duration time.Duration `json:"elapsed_ns"`
}

type Summary struct {
	RoundTimes []time.Duration `json:"round_elapsed_ns"`
	Scope      string          `json:"scope"`
	Slots      int             `json:"slots"`
	Peak       int             `json:"peak_in_flight"`
	Results    []Result        `json:"results"`
}

type tool struct {
	name, version, digest string
	size                  int64
}

func (o Options) slots() (int, error) {
	if !filepath.IsAbs(o.Dir) || o.Parallel < 1 || o.Parallel > 4 || o.MemoryMiB < 1 || o.ScratchMiB < 1 || o.CPUSeconds < 1 || o.CPUSeconds > 60 || o.Timeout <= 0 || o.Timeout > time.Minute || o.Rounds < 1 || o.Rounds > 20 {
		return 0, errors.New("engine-check requires an absolute tools directory, parallelism 1-4, positive budgets, CPU and timeout up to 60 seconds, and 1-20 rounds")
	}
	n := min(o.Parallel, runtime.GOMAXPROCS(0), o.ScratchMiB/scratchMiB, (o.MemoryMiB-imagesMiB)/(addressMiB+maxToolMiB))
	if n < 1 {
		return 0, fmt.Errorf("insufficient startup budget, need at least %d MiB of memory and %d MiB of scratch space", imagesMiB+addressMiB+maxToolMiB, scratchMiB)
	}
	return n, nil
}

type probe struct {
	spec  tool
	image []byte
	hash  string
}

func Run(ctx context.Context, o Options, nativeVersion string) (Summary, error) {
	checks := []probe{
		{spec: tool{"krino", nativeVersion, "", 0}},
		{spec: tool{"trivy", "0.77.0", "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37", 177332384}},
		{spec: tool{"grype", "0.122.1", "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b", 95482016}},
		{spec: tool{"clairctl", "4.9.0", "202ba386620bb8720631e34381fa24621536045ff898dd6d08a3b64ee3d52328", 26767652}},
	}
	if _, err := o.slots(); err != nil {
		return Summary{}, err
	}
	applyHostLimits(&o)
	return schedule(ctx, o, checks, checkVersion)
}

// A round is a barrier. A tool can own at most one active slot and its
// verified image is retained only until this invocation returns.
func schedule(ctx context.Context, o Options, checks []probe, run func(context.Context, Options, *probe, *Result) string) (Summary, error) {
	slots, err := o.slots()
	if err != nil {
		return Summary{}, err
	}
	s := Summary{Scope: "Local version checks only. No workload, database or Clair service tested.", Slots: slots}
	emit := func(r Result) {
		if o.Progress != nil {
			o.Progress(r)
		}
	}
	incomplete := false
	for round := 1; round <= o.Rounds; round++ {
		started := time.Now()
		batch := make([]Result, len(checks))
		for i := range checks {
			batch[i] = Result{Tool: checks[i].spec.name, Round: round, State: "queued"}
			emit(batch[i])
		}
		done := make(chan int, slots)
		active, next := 0, 0
		for next < len(checks) || active > 0 {
			for next < len(checks) && active < slots {
				i := next
				next++
				if ctx.Err() != nil {
					batch[i].State = "cancelled"
					emit(batch[i])
					incomplete = true
					continue
				}
				active++
				s.Peak = max(s.Peak, active)
				batch[i].State = "running"
				emit(batch[i])
				go func() {
					start := time.Now()
					child, cancel := context.WithTimeout(ctx, o.Timeout)
					r := &batch[i]
					r.State = run(child, o, &checks[i], r)
					if errors.Is(child.Err(), context.DeadlineExceeded) {
						r.State = "timed_out"
					} else if child.Err() != nil {
						r.State = "cancelled"
					}
					cancel()
					if r.State != "version_verified" {
						r.Version = ""
					}
					r.Duration = time.Since(start)
					done <- i
				}()
			}
			if active > 0 {
				i := <-done
				active--
				if batch[i].State != "version_verified" {
					incomplete = true
				}
				emit(batch[i])
			}
		}
		s.RoundTimes = append(s.RoundTimes, time.Since(started))
		s.Results = append(s.Results, batch...)
		if ctx.Err() != nil {
			return s, ctx.Err()
		}
	}
	if incomplete {
		return s, errors.New("one or more local engine checks did not pass")
	}
	return s, nil
}
