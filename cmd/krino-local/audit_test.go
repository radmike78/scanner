package main

import (
	"context"
	"github.com/radmike78/scanner/internal/platform"
	"net/http/httptest"
	"strings"
	"testing"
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
