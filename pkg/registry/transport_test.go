package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCatalogThrottle(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := count.Add(1)
		if n == 2 {
			w.WriteHeader(200)
			return
		}
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(429)
	}))
	defer server.Close()
	c := Connection{ID: "lab", Tenant: "blue", Host: strings.TrimPrefix(server.URL, "https://"), Rate: 50, Page: 2, Interval: 60, Repositories: []string{"team"}}
	r, err := c.connect()
	if err != nil {
		t.Fatal(err)
	}
	r.client = server.Client()
	defer r.client.CloseIdleConnections()
	if _, _, state := r.get(t.Context(), "/v2/_catalog"); state != "" || count.Load() != 2 || r.remaining != 254 {
		t.Fatal("retry failed or uncharged")
	}
	if _, _, state := r.get(t.Context(), "/v2/_catalog"); state != incomplete || count.Load() != 4 {
		t.Fatal("retry count")
	}
	if _, _, state := r.get(t.Context(), "/v2/_catalog"); state != incomplete || count.Load() != 4 {
		t.Fatal("throttle ignored")
	}
	r.remaining = 8
	r.next = time.Now().Add(time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, state := r.get(ctx, "/v2/_catalog"); state != incomplete || count.Load() != 4 {
		t.Fatal("cancelled request sent")
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, input := range []string{"", "-1", "4", "86400", "latest", now.Add(30 * time.Second).Format(http.TimeFormat)} {
		if _, ok := retryAt(http.Header{"Retry-After": []string{input}}, now); ok {
			t.Fatal("accepted", input)
		}
	}
	later := now.Add(2 * time.Second)
	for _, input := range []string{"2", later.Format(http.TimeFormat)} {
		if when, ok := retryAt(http.Header{"Retry-After": []string{input}}, now); !ok || !when.Equal(later) {
			t.Fatal(input)
		}
	}
}
