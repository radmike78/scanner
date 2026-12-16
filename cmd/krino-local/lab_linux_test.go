package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLabReviewBoundaries(t *testing.T) {
	for _, tc := range []struct {
		role, body string
		want       int
	}{
		{"", "{}", 403}, {"approver", "{}", 403}, {"analyst", strings.Repeat("1", 4097), 413},
		{"analyst", `{"state":"verified","production_authorized":true}`, 422},
	} {
		req := httptest.NewRequest("POST", "/local/lab-review", strings.NewReader(tc.body))
		req.Header.Set("X-Local-Role", tc.role)
		w := httptest.NewRecorder()
		routes(nil, nil).ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatal(w.Code)
		}
	}
}
