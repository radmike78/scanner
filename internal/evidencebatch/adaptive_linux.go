package evidencebatch

import (
	"context"
	"errors"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// Admission is sampled once per batch. Run still reserves each producer's
// actual request before starting it and releases the reservation on join.
type Admission struct {
	Capacity Budget
	Slots    int
	Reason   string
}

type resources struct {
	cpu, memory, scratch int
	ioWait               float64 // PSI some.avg10 in percent, negative when unavailable
}

func headroom(maximum, used string) int {
	limit, err := strconv.ParseUint(strings.TrimSpace(maximum), 10, 64)
	current, e := strconv.ParseUint(strings.TrimSpace(used), 10, 64)
	if err != nil || e != nil {
		return -1
	}
	if current >= limit {
		return 0
	}
	return int(min((limit-current)>>20, uint64(math.MaxInt)))
}

func cpuBudget(quota string, procs int) int {
	if procs <= 0 {
		return 0
	}
	limit := min(procs, math.MaxInt/1000) * 1000
	fields := strings.Fields(quota)
	if len(fields) != 2 {
		return min(1000, limit)
	}
	if fields[0] == "max" {
		return limit
	}
	q, e := strconv.ParseInt(fields[0], 10, 53)
	p, e2 := strconv.ParseInt(fields[1], 10, 53)
	if e != nil || e2 != nil || q <= 0 || p <= 0 {
		return min(1000, limit)
	}
	return int(min(int64(limit), q*1000/p))
}

func pressure(text string) float64 {
	for line := range strings.SplitSeq(text, "\n") {
		parts := strings.Fields(line)
		if len(parts) < 2 || parts[0] != "some" || !strings.HasPrefix(parts[1], "avg10=") {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimPrefix(parts[1], "avg10="), 64)
		if err == nil && n >= 0 && n <= 100 {
			return n
		}
	}
	return -1
}

func sample() resources {
	// Literal kernel paths only. An unavailable metric falls back to the configured cap.
	read := func(raw []byte, err error) string {
		if err != nil {
			return ""
		}
		return string(raw)
	}
	const group = "/sys/fs/cgroup/"
	free := -1
	var stat syscall.Statfs_t
	if syscall.Statfs(os.TempDir(), &stat) == nil && stat.Bsize > 0 {
		free = int(min((stat.Bavail*uint64(stat.Bsize))>>20, uint64(math.MaxInt)))
	}
	wait := pressure(read(os.ReadFile(group + "io.pressure")))
	if wait < 0 {
		wait = pressure(read(os.ReadFile("/proc/pressure/io")))
	}
	return resources{cpuBudget(read(os.ReadFile(group+"cpu.max")), runtime.GOMAXPROCS(0)),
		headroom(read(os.ReadFile(group+"memory.max")), read(os.ReadFile(group+"memory.current"))), free, wait}
}

func choose(maximum Budget, slots int, size int64, tasks []Task, host resources) (Admission, error) {
	if !maximum.valid() || slots < 1 || slots > 16 || size < 0 || len(tasks) == 0 || len(tasks) > 16 {
		return Admission{}, errors.New("invalid admission inputs")
	}
	cap := maximum
	cap.CPU = min(cap.CPU, host.cpu)
	if host.memory >= 0 {
		cap.Memory = min(cap.Memory, host.memory)
	}
	if host.scratch >= 0 {
		cap.Scratch = min(cap.Scratch, host.scratch)
	}
	if !cap.valid() {
		return Admission{}, errors.New("no available resource budget")
	}
	// Limit the maximum possible number of simultaneous producers by
	// the smallest eligible request. Run enforces the exact vector sum.
	n := 0
	fewest := cap
	fewest.Scratch = math.MaxInt
	for _, t := range tasks {
		if !t.Need.valid() {
			return Admission{}, errors.New("invalid reservation")
		}
		if t.Produce == nil || !t.Need.fits(cap) {
			continue
		}
		n++
		fewest.CPU = min(fewest.CPU, t.Need.CPU)
		fewest.Memory = min(fewest.Memory, t.Need.Memory)
		fewest.Scratch = min(fewest.Scratch, t.Need.Scratch)
	}
	count := min(slots, n, cap.CPU/fewest.CPU, cap.Memory/fewest.Memory)
	if fewest.Scratch > 0 {
		count = min(count, cap.Scratch/fewest.Scratch)
	}
	// Conservative initial policy, not a measured universal crossover.
	switch {
	case size <= 1<<20:
		return Admission{cap, 1, "small input"}, nil
	case host.memory < 0 || host.scratch < 0 || host.ioWait < 0:
		return Admission{cap, 1, "incomplete telemetry"}, nil
	case host.ioWait >= 10:
		return Admission{cap, 1, "I/O pressure"}, nil
	default:
		return Admission{cap, max(1, count), "resource limits"}, nil
	}
}

func (b *Batch) RunAdaptive(ctx context.Context, maximum Budget, slots int, size int64, tasks []Task) ([]Result, Admission, error) {
	a, err := choose(maximum, slots, size, tasks, sample())
	if err != nil {
		return nil, a, err
	}
	results, err := b.Run(ctx, a.Capacity, a.Slots, tasks)
	return results, a, err
}
