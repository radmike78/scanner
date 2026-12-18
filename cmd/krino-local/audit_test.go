package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuditAuthority(t *testing.T) {
	s := localService{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.audit.current = auditStatus{ID: "active", State: "running"}
	s.audit.owner = "owner"
	s.audit.cancel = cancel
	for _, v := range []struct {
		role, key, id, body string
		want                int
	}{
		{"reviewer", "owner", "active", "", 403}, {"analyst", "", "active", "", 403},
		{"analyst", "other", "active", "", 404}, {"analyst", "owner", "wrong", "", 404},
		{"analyst", "owner", "", "{\"path\":\"image.tar\"}", 422},
		{"analyst", "owner", "active", "", 200}, {"analyst", "owner", "active", "", 409},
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
