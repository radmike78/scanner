package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

// Imported jobs use the hash of a valid JSON document. These domain-separated
// policy IDs cannot be selected by uploading a native-looking snapshot.
func policy(kind string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("krino.local.posture/v1\x00"+kind)))
}

func origin(revision string) string {
	switch revision {
	case platform.SavedRevision(policy("offline-packages")):
		return "Offline image scan · partial coverage"
	case platform.SavedRevision(policy("oci-archive")):
		return "Native · OCI inventory"
	case platform.SavedRevision(policy("worker")):
		return "Native · running worker"
	case platform.SavedRevision(policy("configuration")):
		return "Native · entered settings"
	default:
		return "Imported evidence"
	}
}

type settings struct {
	Scope         string                `json:"scope,omitempty"`
	Category      string                `json:"category,omitempty"`
	Configuration *report.Configuration `json:"configuration,omitempty"`
	Kind          string                `json:"kind"`
	Samples       int                   `json:"samples"`
	Application   string                `json:"application"`
	Asset         string                `json:"asset"`
	Cluster       string                `json:"cluster"`
	Namespace     string                `json:"namespace"`
	Exposure      string                `json:"exposure"`
	HostAccess    *bool                 `json:"host_access"`
}

func parseSettings(data []byte) (settings, error) {
	var v settings
	if json.Unmarshal(data, &v, json.RejectUnknownMembers(true)) != nil {
		return v, invalid
	}
	if v.Scope != "" && (v.Category != "" || v.Scope == "compliance" || scopeCategories(v.Scope) == nil) {
		return v, invalid
	}
	switch v.Kind {
	case "worker":
		if v.Category != "" && v.Category != "hardening" && v.Category != "industry" || v != (settings{Kind: "worker", Samples: v.Samples, Category: v.Category, Scope: v.Scope}) || v.Samples != 3 && v.Samples != 8 {
			return v, invalid
		}
	case "kubernetes", "openshift":
		if v.Samples != 0 || v.Application == "" || v.Asset == "" || v.Cluster == "" || v.Namespace == "" || v.HostAccess == nil && v.Exposure == "" && (v.Configuration == nil || len(v.Configuration.Values) == 0) {
			return v, invalid
		}
	default:
		return v, invalid
	}
	return v, nil
}

type progress struct {
	ID    string `json:"id"`
	Count int    `json:"count"`
	Total int    `json:"total"`
}
type sampler struct {
	mu      sync.Mutex
	current progress
	stop    context.CancelFunc
}

func (s *sampler) status() progress {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}
func (s *sampler) cancel(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop == nil || s.current.ID != id {
		return false
	}
	s.stop()
	return true
}

func processFlags(v *report.WorkerEvidence, data string) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "NoNewPrivs:":
			if fields[1] == "0" || fields[1] == "1" {
				allowed := fields[1] == "0"
				v.PrivilegeGain = &allowed
			}
		case "Seccomp:":
			if fields[1] == "0" || fields[1] == "1" || fields[1] == "2" {
				missing := fields[1] != "2"
				v.Unfiltered = &missing
			}
		case "CapEff:":
			if caps, err := strconv.ParseUint(fields[1], 16, 64); err == nil {
				anyCaps := caps != 0
				v.EffectiveCaps = &anyCaps
			}
		}
	}
}

// The submission slot serializes samplers. Hold it until the validated
// snapshot is handed off to PostgreSQL. No target path or PID is accepted.
func (s *sampler) measure(parent context.Context, n int) (*report.WorkerEvidence, error) {
	ctx, stop := context.WithCancel(parent)
	defer stop()
	var token [16]byte
	rand.Read(token[:])
	id := fmt.Sprintf("%x-%x-%x-%x-%x", token[:4], token[4:6], token[6:8], token[8:10], token[10:])
	s.mu.Lock()
	s.current = progress{ID: id, Total: n}
	s.stop = stop
	s.mu.Unlock()
	root := os.Geteuid() == 0
	v := &report.WorkerEvidence{Samples: n, Root: &root}
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		processFlags(v, string(data))
	}
	if raw, err := os.ReadFile("/proc/sys/fs/protected_hardlinks"); err == nil {
		v.Hardlinks = kernelBool(strings.TrimSpace(string(raw)))
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/randomize_va_space"); err == nil {
		v.ASLR = strings.TrimSpace(string(raw))
		if v.ASLR == "1" || v.ASLR == "2" || runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
			supported := true
			v.ASLRSupported = &supported
		}
	}
	if raw, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		v.ReadOnly = rootMount(string(raw))
	}
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	for i := 0; i < n; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
		if ctx.Err() != nil {
			break
		}
		metrics.Read(samples)
		v.PeakHeap = max(v.PeakHeap, samples[0].Value.Uint64())
		v.PeakTasks = max(v.PeakTasks, runtime.NumGoroutine())
		s.mu.Lock()
		s.current.Count++
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = progress{}
	s.stop = nil
	return v, ctx.Err()
}

func (v settings) request(worker *report.WorkerEvidence, now time.Time) (platform.Request, error) {
	kind := "configuration"
	status := "partial"
	posture := report.Posture{}
	if worker != nil {
		kind = "worker"
		v.Kind = "evaluation_worker"
		v.Asset = "krino-eval-processor"
		v.Application = "Krino"
		posture.Worker = worker
		if worker.PrivilegeGain != nil && worker.EffectiveCaps != nil && worker.Unfiltered != nil {
			status = "complete"
		}
	} else {
		posture.Cluster = &report.ClusterEvidence{Cluster: v.Cluster, Namespace: v.Namespace, Exposure: v.Exposure, HostAccess: v.HostAccess}
	}
	type obj = map[string]any
	run := obj{"engine": "krino-posture", "version": "1", "feed": "local-policy-v1", "status": status, "observations": []obj{}}
	asset := obj{"id": v.Asset, "application": v.Application, "kind": v.Kind, "posture": posture, "expected": []string{"krino-posture", "vulnerability-assessment"}, "runs": []obj{run}}
	doc := obj{"schema": "krino.snapshot/v1", "captured_at": now, "assets": []obj{asset}}
	if v.Scope != "" {
		doc["assessment_profile"] = scopeCategories(v.Scope)
	} else if v.Category != "" {
		doc["assessment_profile"] = []string{v.Category}
	}
	if v.Configuration != nil {
		asset["configuration"] = v.Configuration
	}
	body, err := json.Marshal(doc, json.Deterministic(true))
	if err != nil {
		return platform.Request{}, err
	}
	if _, err = report.ReadPortfolio(bytes.NewReader(body), false, ""); err != nil {
		return platform.Request{}, err
	}
	return platform.Request{Source: body, Format: "snapshot", Feed: policy(kind), Need: platform.Budget{CPU: 500, Memory: 256}, Timeout: 180, Attempts: 3}, nil
}

func (s *localService) native(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		http.Error(w, "Configuration exceeds 4 KiB", 413)
		return
	}
	v, err := parseSettings(data)
	if err != nil {
		http.Error(w, "Choose a worker sample count or provide workload settings and at least one known exposure or access value.", 422)
		return
	}
	var worker *report.WorkerEvidence
	if v.Kind == "worker" {
		worker, err = s.sampling.measure(r.Context(), v.Samples)
		if err != nil {
			http.Error(w, "Sampling cancelled. Nothing was queued.", 409)
			return
		}
	}
	req, err := v.request(worker, time.Now().UTC())
	if err != nil {
		http.Error(w, "Invalid workload labels or settings. Nothing was queued.", 422)
		return
	}
	ticket, err := s.db.Submit(r.Context(), req)
	if err != nil {
		http.Error(w, "Submission unconfirmed. Refresh history before retrying.", 503)
		return
	}
	send(w, 202, ticket)
}

func (s *localService) system(w http.ResponseWriter, r *http.Request) {
	raw, err := s.db.List(r.Context(), "fleet", "", 0)
	var workers []struct {
		State     string    `json:"state"`
		Heartbeat time.Time `json:"heartbeat"`
		CPU       int       `json:"cpu"`
		Memory    int       `json:"memory"`
	}
	if err != nil || json.Unmarshal(raw, &workers) != nil || len(workers) != 1 {
		http.Error(w, "Worker registration unavailable", 503)
		return
	}
	send(w, 200, workers[0])
}

func kernelBool(v string) *bool {
	if v != "0" && v != "1" {
		return nil
	}
	b := v == "1"
	return &b
}

func rootMount(data string) *bool {
	var result *bool
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 7 || fields[4] != "/" {
			continue
		}
		mode, _, _ := strings.Cut(fields[5], ",")
		if result != nil || mode != "ro" && mode != "rw" {
			return nil
		}
		ro := mode == "ro"
		result = &ro
	}
	return result
}
