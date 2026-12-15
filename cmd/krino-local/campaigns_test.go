package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCampaignAccessAndBackpressure(t *testing.T) {
	key := strings.Repeat("a", 64)
	for _, tc := range []struct {
		role, key string
		code      int
	}{
		{"", "", 403}, {"admin", key, 403}, {"analyst", "not-a-credential", 403}, {"approver", "", 403}, {"analyst", key, 429}, {"approver", key, 429},
	} {
		req := httptest.NewRequest("GET", "/local/campaigns", nil)
		req.Header.Set("X-Local-Role", tc.role)
		req.Header.Set("X-Local-Key", tc.key)
		w := httptest.NewRecorder()
		s := localService{pages: make(chan struct{})}
		s.campaigns(w, req)
		if w.Code != tc.code {
			t.Fatalf("%s returned %d", tc.role, w.Code)
		}
	}
}
