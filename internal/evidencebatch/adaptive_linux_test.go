package evidencebatch

import (
	"testing"
)

func TestAdaptiveAdmission(t *testing.T) {
	tasks := []Task{task("a"), task("b"), task("c")}
	capacity := Budget{2000, 128, 10}
	for _, tc := range []struct {
		size      int64
		available resources
		slots     int
	}{
		{159, resources{2000, 128, 10, 0}, 1},
		{8 << 20, resources{2000, 128, 10, 0}, 3},
		{8 << 20, resources{1000, 128, 10, 0}, 2},
		{8 << 20, resources{2000, 10, 10, 0}, 1},
		{8 << 20, resources{2000, 128, 2, 0}, 2},
		{8 << 20, resources{2000, 128, 10, 10}, 1},
		{8 << 20, resources{2000, 128, 10, -1}, 1},
		{8 << 20, resources{2000, -1, 10, 0}, 1},
	} {
		a, err := choose(capacity, 3, tc.size, tasks, tc.available)
		if err != nil || a.Slots != tc.slots || !a.Capacity.fits(capacity) {
			t.Fatal(tc, a, err)
		}
	}
	if _, err := choose(capacity, 3, 8<<20, tasks, resources{1000, 0, 5, 0}); err == nil {
		t.Fatal("memory exhaustion ignored")
	}
	if cpuBudget("75000 100000", 2) != 750 || cpuBudget("max 100000", 2) != 2000 || cpuBudget("0 0", 2) != 1000 || headroom("4294967296", "3221225472") != 1024 || headroom("1", "2") != 0 || pressure("some avg10=14.50 avg60=0\n") != 14.5 || pressure("some avg10=NaN") != -1 {
		t.Fatal("invalid telemetry parsing")
	}
	var b Batch
	results, a, err := b.RunAdaptive(t.Context(), capacity, 3, 159, tasks)
	if err != nil || a.Slots != 1 || len(results) != 3 {
		t.Fatal(results, a, err)
	}
	t.Logf("live admission %+v", a)
}

func TestQuotaArithmetic(t *testing.T) {
	if cpuBudget("max", -1) != 0 || cpuBudget("max", int(^uint(0)>>1)) < 1000 || cpuBudget("4503599627370495 1", 3) != 3000 || cpuBudget("5 10", 3) != 500 {
		t.Fatal("unsafe quota conversion")
	}
}
