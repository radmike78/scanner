package main

import (
	"context"
	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuditAuthority(t *testing.T) {
	s := localService{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const active = "d8124b31-4f5b-4b77-80c5-6e6525a02e95"
	s.audit.status = func(_ context.Context, key, id string, stop bool) ([]platform.ScanStatus, error) {
		if id != active || key != "owner" {
			return nil, nil
		}
		if stop {
			if ctx.Err() != nil {
				return nil, nil
			}
			cancel()
		}
		return []platform.ScanStatus{{ID: id}}, nil
	}
	for _, v := range []struct {
		role, key, id, body string
		want                int
	}{
		{"reviewer", "owner", active, "", 403}, {"analyst", "", active, "", 403},
		{"analyst", "other", active, "", 404}, {"analyst", "owner", "wrong", "", 404},
		{"analyst", "owner", "", "{\"path\":\"image.tar\"}", 422},
		{"analyst", "owner", active, "", 200}, {"analyst", "owner", active, "", 409},
	} {
		r := httptest.NewRequest("POST", "/local/image-audit", strings.NewReader(v.body))
		r.SetPathValue("id", v.id)
		r.Header.Set("X-Local-Role", v.role)
		r.Header.Set("X-Local-Key", v.key)
		w := httptest.NewRecorder()
		s.auditRoute(w, r)
		if w.Code != v.want {
			t.Fatal(v, w.Code)
		}
		if (v.want == 403 || v.want == 404 || v.want == 422) && ctx.Err() != nil {
			t.Fatal("unauthorized cancellation")
		}
	}
	if ctx.Err() == nil {
		t.Fatal("cancellation lost")
	}
}

func TestAuditSchedule(t *testing.T) {
	now := time.Now()
	c := audit.Catalog{Expires: now.Add(5 * time.Minute), Feeds: map[string]time.Time{"krino": now.Add(time.Minute), "trivy": now.Add(time.Hour)}}
	if canSchedule(c, []string{"grype"}, now) || canSchedule(c, []string{"krino"}, c.Feeds["krino"]) || canSchedule(c, []string{"trivy"}, c.Expires) {
		t.Fatal("missing or expired authority")
	}
	if !canSchedule(c, []string{"krino", "trivy", "clair"}, now.Add(2*time.Minute)) {
		t.Fatal("partial coverage blocked")
	}
}

func TestBlockedMediaPreservesOtherEngines(t *testing.T) {
	now := time.Now()
	expires := now.Add(time.Minute)
	c := audit.Catalog{Expires: expires, Feeds: map[string]time.Time{"krino": expires, "trivy": expires}, MediaIssues: map[string]string{"trivy": "reader"}}
	if canSchedule(c, []string{"trivy"}, now) || !canSchedule(c, []string{"trivy", "krino"}, now) {
		t.Fatal("unavailable scanner should neither count as ready nor prevent another scanner running")
	}
}
func TestBindAssessmentToApprovedFeed(t *testing.T) {
	now := time.Now()
	expires := now.Add(time.Hour)
	id := audit.FeedIdentity{Reader: "osv-v1", Digest: strings.Repeat("a", 64), Issued: now}
	c := audit.Catalog{Feeds: map[string]time.Time{"krino": expires}, Identities: map[string]audit.FeedIdentity{"krino": id}}
	good := audit.Run{Engine: "krino", Version: id.Reader, Feed: id.Digest, Status: "partial"}
	if !acceptedRun(c, good, expires) || !acceptedRun(c, audit.Run{Engine: "clair", Status: "unavailable"}, expires) || acceptedRun(c, good, expires.Add(time.Second)) {
		t.Fatal("incorrect evidence decision")
	}
	for _, change := range []func(*audit.Run){func(r *audit.Run) { r.Engine = "clair" }, func(r *audit.Run) { r.Feed = strings.Repeat("f", 64) }, func(r *audit.Run) { r.Version = "other" }} {
		bad := good
		change(&bad)
		if acceptedRun(c, bad, expires) {
			t.Fatal("accepted unapproved version or database")
		}
	}
}
