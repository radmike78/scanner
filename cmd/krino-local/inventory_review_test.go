package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInventoryReviewAccess(t *testing.T) {
	service := localService{pages: make(chan struct{})}
	id := "11111111-1111-1111-1111-111111111111"
	for _, tc := range []struct {
		role, key, job string
		status         int
	}{{"analyst", "", id, 403}, {"approver", strings.Repeat("a", 64), id, 403}, {"analyst", strings.Repeat("a", 64), "malformed", 404}, {"analyst", strings.Repeat("a", 64), id, 429}} {
		req := httptest.NewRequest("GET", "/local/inventory-review/"+tc.job, nil)
		req.SetPathValue("job", tc.job)
		req.Header.Set("X-Local-Role", tc.role)
		req.Header.Set("X-Local-Key", tc.key)
		w := httptest.NewRecorder()
		service.inventoryReview(w, req)
		if w.Code != tc.status {
			t.Fatal(tc.role, w.Code)
		}
	}
}
