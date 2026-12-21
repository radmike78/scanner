package main

import (
	"encoding/json/v2"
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
