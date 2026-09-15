package runtimeevent

import (
	"strings"
	"testing"
	"time"
)

func batch() Batch {
	now := time.Date(2026, 9, 3, 9, 0, 0, 0, time.UTC)
	return Batch{
		SchemaVersion: SchemaVersion,
		BatchID:       "b1",
		Agent: AgentInfo{
			ID: "agent-1", Node: "worker-03", Version: "0.0.1", Mode: ModeEnforce,
			KernelRelease: "5.14.0", BTF: true,
		},
		SentAt:      now,
		WindowStart: now.Add(-time.Hour),
		WindowEnd:   now,
		Events: []Event{{
			ID:      "e1",
			Kind:    KindProcessExec,
			Subject: Subject{AssetID: "running_container:pod-a"},
			Process: Process{PID: 1, Comm: "java"},
		}},
	}
}

func TestValidateAcceptsAWellFormedBatch(t *testing.T) {
	b := batch()
	if err := b.Validate(); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}

func TestValidateRejectsUnattributableEvents(t *testing.T) {
	b := batch()
	b.Events[0].Subject.AssetID = ""
	err := b.Validate()
	if err == nil || !strings.Contains(err.Error(), "subject.asset_id") {
		t.Fatalf("Validate() = %v, want an error about subject.asset_id", err)
	}
}

func TestValidateRejectsDuplicateEventIDs(t *testing.T) {
	b := batch()
	dup := b.Events[0]
	b.Events = append(b.Events, dup)
	err := b.Validate()
	if err == nil || !strings.Contains(err.Error(), "duplicate id") {
		t.Fatalf("Validate() = %v, want a duplicate id error: ids are the idempotency key", err)
	}
}

func TestValidateRejectsUnknownMode(t *testing.T) {
	b := batch()
	b.Agent.Mode = "yolo"
	if err := b.Validate(); err == nil {
		t.Fatal("Validate() = nil, want an error for an unknown agent mode")
	}
}

func TestLossyReportsDroppedEventsAndDegradedAgents(t *testing.T) {
	b := batch()
	if b.Lossy() {
		t.Fatal("Lossy() = true for a clean batch")
	}
	b.Dropped = map[EventKind]uint64{KindFileOpen: 12}
	if !b.Lossy() {
		t.Fatal("Lossy() = false with dropped events: silence after a drop is not evidence of absence")
	}
	b.Dropped = nil
	b.Agent.Degraded = true
	if !b.Lossy() {
		t.Fatal("Lossy() = false for a degraded agent")
	}
}
