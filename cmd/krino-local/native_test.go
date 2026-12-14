package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

func TestNativeScopes(t *testing.T) {
	for _, bad := range []string{`{"kind":"worker","samples":12}`, `{"kind":"worker","samples":3,"path":"/tmp"}`, `{"kind":"worker","samples":3,"samples":8}`, `{"kind":"worker","samples":3,"asset":"something-else"}`, `{"kind":"host"}`, `{"kind":"kubernetes","cluster":"a","namespace":"b","asset":"c","application":"d"}`} {
		if _, err := parseSettings([]byte(bad)); err == nil {
			t.Fatal("accepted invalid scope")
		}
	}
	now := time.Now().UTC()
	for _, kind := range []string{"worker", "kubernetes", "openshift"} {
		v := settings{Kind: kind, Asset: "payments", Application: "Billing", Cluster: "west", Namespace: "app", Exposure: "internet"}
		var worker *report.WorkerEvidence
		if kind == "worker" {
			v = settings{Kind: kind, Samples: 3}
			worker = &report.WorkerEvidence{Samples: 3, PeakHeap: 1360, PeakTasks: 12}
			processFlags(worker, "CapEff: 0000000000000000\nSeccomp: 2\nNoNewPrivs: 1")
			if *worker.EffectiveCaps || *worker.Unfiltered || *worker.PrivilegeGain {
				t.Fatal(worker)
			}
		}
		raw, _ := json.Marshal(v)
		conf, err := parseSettings(raw)
		if err != nil {
			t.Fatal(err)
		}
		req, err := conf.request(worker, now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
		if err != nil || len(p.Checks) != 5 || p.Totals.Gaps < 1 || len(p.Findings) > 0 || !strings.HasPrefix(origin(platform.SavedRevision(req.Feed)), "Native") {
			t.Fatal(kind, err, p)
		}
		if worker == nil && p.Checks[1].Status != "review" {
			t.Fatal(p.Checks)
		}
		raw, _ = json.Marshal(submission{Format: "snapshot", Data: req.Source})
		imported, err := prepare(raw, now)
		if err != nil || origin(platform.SavedRevision(imported.Feed)) != "Imported evidence" {
			t.Fatal("spoofable origin", err)
		}
	}
}

func TestWorkerUnknownAndCancellation(t *testing.T) {
	v := &report.WorkerEvidence{Samples: 8, PeakHeap: 100, PeakTasks: 10}
	processFlags(v, "CapEff: nope\nSeccomp: 99")
	req, err := (settings{}).request(v, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	p, err := report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
	if err != nil || p.Totals.Gaps != 2 || p.Checks[1].Status != "missing" {
		t.Fatal("unknown settings hidden")
	}
	var s sampler
	done := make(chan error, 1)
	go func() { _, err := s.measure(context.Background(), 8); done <- err }()
	deadline := time.Now().Add(2 * time.Second)
	for s.status().Count == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	id := s.status().ID
	if !jobID.MatchString(id) || s.cancel("other") || !s.cancel(id) || <-done != context.Canceled || s.cancel(id) {
		t.Fatal("cancellation failed")
	}
}

func TestLocalMountEvidence(t *testing.T) {
	for _, mode := range []string{"ro", "rw"} {
		raw := "1 2 3 / / " + mode + ",nodev - overlay overlay rw"
		v := rootMount(raw)
		if v == nil || *v != (mode == "ro") || rootMount(raw+"\n"+raw) != nil {
			t.Fatal("ambiguous mount state")
		}
	}
	if rootMount("1 2 3 / /tmp ro - tmpfs") != nil || kernelBool("2") != nil || *kernelBool("0") || !*kernelBool("1") {
		t.Fatal("missing support interpreted as measurement")
	}
}

func TestGuidedNativeScope(t *testing.T) {
	for _, raw := range []string{`{"kind":"worker","samples":3,"scope":"compliance"}`, `{"kind":"worker","samples":3,"scope":"security","category":"industry"}`, `{"kind":"worker","samples":3,"scope":"vulnerabilities"}`} {
		if _, err := parseSettings([]byte(raw)); err == nil {
			t.Fatal(raw)
		}
	}
	v, err := parseSettings([]byte(`{"kind":"worker","samples":3,"scope":"security"}`))
	if err != nil {
		t.Fatal(err)
	}
	req, err := v.request(&report.WorkerEvidence{Samples: 3, PeakHeap: 1024, PeakTasks: 1}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	p, err := report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
	if err != nil || len(p.Practices.Profile) != 1 || p.Practices.Profile[0] != "hardening" || p.Totals.Gaps < 1 {
		t.Fatal("lost native scope or scanner gaps", err)
	}
}
