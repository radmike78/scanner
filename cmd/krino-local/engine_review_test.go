package main

import (
	"encoding/json/v2"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/registry"
)

func TestEngineReviewAccess(t *testing.T) {
	service := localService{pages: make(chan struct{})}
	id := "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct {
		role, key, job string
		status         int
	}{{"analyst", "", id, 403}, {"approver", strings.Repeat("a", 64), id, 403}, {"analyst", strings.Repeat("a", 64), "malformed", 404}, {"analyst", strings.Repeat("a", 64), id, 429}} {
		req := httptest.NewRequest("GET", "/local/engine-review/"+tc.job, nil)
		req.SetPathValue("job", tc.job)
		req.Header.Set("X-Local-Role", tc.role)
		req.Header.Set("X-Local-Key", tc.key)
		w := httptest.NewRecorder()
		service.engineReview(w, req)
		if w.Code != tc.status {
			t.Fatal(tc.role, w.Code)
		}
	}
}

func TestEngineReviewLink(t *testing.T) {
	now := time.Now().UTC()
	l := platform.ImageLink{ID: "link", Current: true, Job: "job", Snapshot: "snapshot", Image: registry.Image{Digest: "sha256:example", Platform: "linux/amd64"}, Due: now.Add(time.Minute)}
	fresh := func() engineReviewResult {
		return engineReviewResult{EngineReceipt: &imageaudit.EngineReceipt{EvidenceScope: imageaudit.EvidenceScope{Tenant: "local", Job: l.Job, Snapshot: l.Snapshot, Link: l.ID}, Schema: "krino.engine-review/v1", Subject: l.Image.Digest, Platform: l.Image.Platform, Until: now.Add(time.Hour)}}
	}
	r := fresh()
	if !r.associate([]platform.ImageLink{l}, now) || !r.Until.Equal(l.Due) {
		t.Fatal(r)
	}
	b, e := json.Marshal(r)
	if e != nil || !strings.Contains(string(b), `"job":"job"`) || !strings.Contains(string(b), `"schema":"krino.engine-review/v1"`) || !strings.Contains(string(b), `"association":`) {
		t.Fatal(string(b), e)
	}
	for _, change := range []func(*platform.ImageLink){
		func(b *platform.ImageLink) { b.ID = "other" },
		func(b *platform.ImageLink) { b.Current = false },
		func(b *platform.ImageLink) { b.Job = "other" },
		func(b *platform.ImageLink) { b.Snapshot = "other" },
		func(b *platform.ImageLink) { b.Profile = "manual" },
		func(b *platform.ImageLink) { b.Image.Platform = "other" },
		func(b *platform.ImageLink) { b.Image.Digest = "other" },
		func(b *platform.ImageLink) { b.Due = now },
	} {
		x := l
		change(&x)
		r = fresh()
		if r.associate([]platform.ImageLink{x}, now) {
			t.Fatal(x)
		}
	}
	r = fresh()
	if r.associate(nil, now) || r.associate([]platform.ImageLink{l, l}, now) {
		t.Fatal("ambiguous or missing")
	}
}
