//go:build linux && amd64

package main

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestThreeWayOverlap(t *testing.T) {
	from := time.Unix(1, 0)
	span := func(a, b time.Duration) interval { return interval{from.Add(a), from.Add(b)} }
	if got := overlap([]interval{span(0, 10), span(2, 8), span(6, 11)}); got != 2 {
		t.Fatal(got)
	}
	for _, v := range [][]interval{
		nil, {span(1, 3), span(1, 4)}, {span(0, 5), span(1, 9), span(5, 11)},
		{span(0, 5), span(1, 9), span(7, 10)}, {span(0, 5), {}, span(1, 4)},
	} {
		if overlap(v) != 0 {
			t.Fatal("reported parallel execution without a common interval")
		}
	}
}

func TestChildFailureAndOutputLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b := limited{stop: cancel}
	if _, err := b.Write(make([]byte, 1<<20)); err != nil || ctx.Err() != nil {
		t.Fatal("incorrect boundary")
	}
	if _, err := b.Write([]byte{0}); err == nil || ctx.Err() == nil || b.buf.Len() != 1<<20 {
		t.Fatal("expected cancellation on overflow")
	}
	started := make(chan struct{})
	var w interval
	if _, err := process(exec.CommandContext(ctx, "/trivy"), cancel, &w, started); err == nil || !w.start.IsZero() {
		t.Fatal("cancelled child counted")
	}
	select {
	case <-started:
	default:
		t.Fatal("failure would strand other engines")
	}
}

func TestRejectUnrelatedEvidence(t *testing.T) {
	for _, s := range cases {
		if _, err := s.verify([]byte("untrusted")); err == nil {
			t.Fatal("archive substitution")
		}
		target := target{sample: s}
		if _, _, err := target.packageID([]byte(`{"manifest_hash":"another","packages":{"p":{"id":"p","name":"krino-inert-marker","version":"1.0.0"}}}`)); err == nil {
			t.Fatal("wrong manifest")
		}
		for _, name := range []string{"grype", "trivy"} {
			if target.validate(name, []byte("{}")) == nil {
				t.Fatal("empty report")
			}
		}
	}
}

func TestExternalOverlapDoesNotProveFourWayOverlap(t *testing.T) {
	base := time.Unix(10, 0)
	span := func(a, b time.Duration) interval { return interval{base.Add(a), base.Add(b)} }
	windows := []interval{span(1, 9), span(2, 8), span(3, 7), span(0, 1)}
	if overlap(windows[:3]) != 4 || overlap(windows) != 0 {
		t.Fatal("overlap conflated")
	}
	windows[3] = span(5, 10)
	if overlap(windows) != 2 {
		t.Fatal("incorrect four-way overlap")
	}
}
