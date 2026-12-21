package main

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/registry"
)

func TestInventoryLinks(t *testing.T) {
	now := time.Now()
	digest := "sha256:" + strings.Repeat("a", 64)
	index := "sha256:" + strings.Repeat("b", 64)
	row := kube.RuntimeRow{State: "running", Repository: "registry.example/team/web", Digest: digest, Platform: "linux/amd64", Declared: index}
	job := "abcdef01-1111-1111-1111-111111111111"
	link := platform.ImageLink{ID: job, Job: job, Authority: "registry.example", Repository: "team/web", Current: true, Due: now.Add(time.Minute), Snapshot: "snap", Image: registry.Image{Digest: digest, Platform: row.Platform, Index: index}}
	record := imageRecord{Job: job, Links: []platform.ImageLink{link, link}, Manifest: digest, Snapshot: "snap", Disputes: 2, Engines: []string{"krino", "grype"}, Complete: 1}
	view := references(kube.ExportInventory{Rows: []kube.RuntimeRow{row, row}}, []*imageRecord{&record}, now)
	if len(view.Reports) != 1 || len(view.Matches[0]) != 1 || len(view.Matches[1]) != 1 || view.Reports[job].Complete != 1 || view.Reports[job].Disputes != 2 {
		t.Fatal(view)
	}
	b, err := json.Marshal(view)
	if err != nil || !strings.Contains(string(b), `"rows":[`) {
		t.Fatal(err, string(b))
	}
	for _, mutate := range []func(*platform.ImageLink){
		func(x *platform.ImageLink) { x.Due = now },
		func(x *platform.ImageLink) { x.Authority = "other.example" },
		func(x *platform.ImageLink) { x.Repository = "team/other" },
		func(x *platform.ImageLink) { x.Current = false },
		func(x *platform.ImageLink) { x.Image.Platform = "linux/arm64" },
		func(x *platform.ImageLink) { x.Image.Index = "" },
		func(x *platform.ImageLink) { x.Profile = "foreign" },
		func(x *platform.ImageLink) { x.Snapshot = "foreign" },
		func(x *platform.ImageLink) { x.Image.Digest = index },
	} {
		l := link
		mutate(&l)
		record.Links = []platform.ImageLink{l}
		if got := references(kube.ExportInventory{Rows: []kube.RuntimeRow{row}}, []*imageRecord{&record}, now); len(got.Reports) != 0 {
			t.Fatal("scope mismatch accepted")
		}
	}
}

func TestInventoryAccess(t *testing.T) {
	for _, tc := range []struct {
		role, credential string
		want             int
	}{
		{"", "", 403}, {"approver", strings.Repeat("e", 64), 403}, {"analyst", "", 403}, {"analyst", strings.Repeat("a", 64), 400},
	} {
		req := httptest.NewRequest("POST", "/local/kube-inventory", strings.NewReader(`{"authorized":false}`))
		req.Header.Set("X-Local-Role", tc.role)
		req.Header.Set("X-Local-Key", tc.credential)
		w := httptest.NewRecorder()
		s := localService{pages: make(chan struct{}, 1)}
		s.clusterInventory(w, req)
		if w.Code != tc.want {
			t.Fatal(tc, w.Code)
		}
	}
}

func TestInventoryOperatorRequests(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, req := range []runtimeRequest{
		{Action: "catalog", Authorized: true},
		{Action: "ownership", Repository: "repo", Identity: hash, Authorized: true},
		{Action: "refresh", Cluster: "west", Identity: hash, Authorized: true},
		{Action: "saved", Cluster: "west", Identity: hash, Authorized: true},
		{Action: "trial", Proposal: hash, Authorized: true},
		{Action: "dispatch", Proposal: hash, Decision: hash, Authorized: true, Confirm: true},
		{Action: "abort", Proposal: hash, Decision: hash, Authorized: true, Confirm: true},
	} {
		q, ok := req.query()
		if !ok || q.Action != req.Action || len(q.Nonce) != 64 {
			t.Fatal(req.Action)
		}
		other, ok := req.query()
		if !ok || other.Nonce == q.Nonce {
			t.Fatal("static challenge")
		}
		if req.Confirm {
			denied := req
			denied.Confirm = false
			if _, ok := denied.query(); ok {
				t.Fatal("missing approval confirmation")
			}
			denied = req
			denied.Decision = ""
			if _, ok := denied.query(); ok {
				t.Fatal("missing decision")
			}
		}
		req.Data = []byte("not an allowed relay request")
		if _, ok := req.query(); ok {
			t.Fatal("relay accepted file")
		}
	}
}

func TestInventoryPolicyScopeIsOperatorOnly(t *testing.T) {
	for _, field := range []string{"policy_pins", "policy", "history"} {
		body := `{"authorized":true,"action":"refresh","cluster":"west","identity":"` + strings.Repeat("a", 64) + `","` + field + `":[]}`
		req := httptest.NewRequest("POST", "/local/kube-inventory", strings.NewReader(body))
		req.Header.Set("X-Local-Role", "analyst")
		req.Header.Set("X-Local-Key", strings.Repeat("b", 64))
		w := httptest.NewRecorder()
		s := localService{pages: make(chan struct{}, 1)}
		s.clusterInventory(w, req)
		if w.Code != 400 {
			t.Fatalf("analyst supplied %s, got HTTP %d", field, w.Code)
		}
	}
}

func TestInventoryTrendExport(t *testing.T) {
	now := time.Now().UTC()
	scope := kube.ReaderScope{Alias: "private-west", Identity: strings.Repeat("d", 64), Namespace: "private-ns", SystemUID: "private-system", NamespaceUID: "private-namespace", PolicyCount: 1}
	pin := kube.ResourcePin{Kind: "Role", Name: "private-role", UID: "private-uid", Version: "private-version"}
	pins, err := json.Marshal([]kube.ResourcePin{pin}, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	scope.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256(pins))
	window := runtimeWindow{Samples: 2, From: now.Add(-10 * time.Minute), Through: now.Add(-time.Minute)}
	req := runtimeRequest{Cluster: scope.Alias, Identity: scope.Identity, Action: "trend", Authorized: true, Confirm: true, Trend: &window}
	s := &kube.ReaderSnapshot{Scope: scope, Captured: window.Through, Inventory: []byte(`{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"namespace":"private-ns","name":"private-pod","uid":"private-uid"},"spec":{"containers":[{"name":"app","image":"private-registry.example/app:latest"}]},"status":{"phase":"Running","containerStatuses":[{"name":"app","state":{"running":{}}}]}}]}`),
		Policy: []kube.PolicyObservation{{Expected: pin, State: "forbidden"}}, Omitted: []string{"Node"},
		History: []kube.RuntimeSample{{Captured: window.From, Inventory: strings.Repeat("a", 64), Running: 3, Unresolved: 2, Drift: 1}, {Captured: now.Add(-11 * time.Minute), Inventory: strings.Repeat("b", 64), Running: 9}},
	}
	q, ok := req.query()
	if !ok || q.Action != "saved" || q.Alias != scope.Alias || q.Identity != scope.Identity {
		t.Fatal(q)
	}
	until := s.Captured.Add(time.Hour)
	rows, ok := req.trendCounts(s, until, now)
	if !ok || len(rows) != 2 || rows[0].Running != 3 || rows[0].Drift != 1 || rows[1].Running != 1 || rows[1].Unresolved != 1 || rows[1].Policies != 1 || rows[1].Unknown != 1 || rows[1].Omitted != 1 {
		t.Fatal(rows)
	}
	raw, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "Node") || strings.Contains(string(raw), "inventory") || strings.Contains(string(raw), strings.Repeat("a", 64)) {
		t.Fatal("sensitive data in report", string(raw))
	}
	for _, adjust := range []func(*runtimeRequest){
		func(r *runtimeRequest) { r.Authorized = false }, func(r *runtimeRequest) { r.Confirm = false }, func(r *runtimeRequest) { r.Action = "refresh" }, func(r *runtimeRequest) { r.Data = []byte("caller input") }, func(r *runtimeRequest) { r.Trend = nil }, func(r *runtimeRequest) { r.Trend.Samples = 14 }, func(r *runtimeRequest) { r.Trend.Samples = 1 }, func(r *runtimeRequest) { r.Trend.From = r.Trend.Through },
	} {
		bad, w := req, window
		bad.Trend = &w
		adjust(&bad)
		if _, ok := bad.query(); ok {
			t.Fatal("bad trend query")
		}
	}
	for _, adjust := range []func(*runtimeRequest){
		func(r *runtimeRequest) { r.Cluster = "other" }, func(r *runtimeRequest) { r.Identity = strings.Repeat("e", 64) }, func(r *runtimeRequest) { r.Trend.From = now.Add(-8 * time.Minute) }, func(r *runtimeRequest) { r.Trend.Through = now }, func(r *runtimeRequest) { r.Trend.Samples = 3 },
	} {
		bad, w := req, window
		bad.Trend = &w
		adjust(&bad)
		if _, ok := bad.trendCounts(s, until, now); ok {
			t.Fatal("changed scope or samples")
		}
	}
	if _, ok := req.trendCounts(s, s.Captured.Add(10*time.Minute), now); ok {
		t.Fatal("included expired sample")
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/local/kube-inventory", strings.NewReader(string(body)))
	request.Header.Set("X-Local-Role", "approver")
	request.Header.Set("X-Local-Key", strings.Repeat("c", 64))
	w := httptest.NewRecorder()
	(&localService{}).clusterInventory(w, request)
	if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code)
	}
}
