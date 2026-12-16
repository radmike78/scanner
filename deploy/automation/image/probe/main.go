// A closed CPU-only classification workload for disposable image tests.
package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"time"
)

func check(ok bool) {
	if !ok {
		panic("application contract failed")
	}
}

func main() {
	started := time.Now()
	check(os.Geteuid() == 65532)
	cfg, err := os.ReadFile("/opt/krino/profile")
	check(err == nil)
	// Exercise a fixed linear decision boundary. The deliberate bad candidate
	// changes a preprocessing configuration, never the weights.
	label := "low"
	score := 3*4 - 2*2
	if score >= 8 && string(cfg) == "v1" {
		label = "high"
	}
	f, err := os.CreateTemp("", "prediction-*")
	check(err == nil && f.Close() == nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			w.WriteHeader(204)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Authorization") != "local-writer" {
			w.WriteHeader(403)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/predict" {
			w.WriteHeader(404)
			return
		}
		if err := os.WriteFile(f.Name(), []byte(label), 0600); err != nil {
			w.WriteHeader(500)
			return
		}
		_, err := w.Write([]byte(label))
		check(err == nil)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 2 * time.Second
	call := func(path, token string, want int) string {
		r, err := http.NewRequest("POST", server.URL+path, nil)
		check(err == nil)
		r.Header.Set("Authorization", token)
		resp, err := client.Do(r)
		check(err == nil)
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		check(err == nil && resp.Body.Close() == nil && resp.StatusCode == want)
		return string(body)
	}
	call("/ready", "", 204)
	ready := time.Since(started).Microseconds()
	call("/predict", "", 401)
	call("/predict", "local-reader", 403)
	begin := time.Now()
	var got string
	for n := 0; n < 20; n++ {
		got = call("/predict", "local-writer", 200)
		check(got == label)
	}
	elapsed := time.Since(begin)
	data, err := os.ReadFile(f.Name())
	check(err == nil && string(data) == got)
	check(json.NewEncoder(os.Stdout).Encode(map[string]any{"release": "1.0", "prediction": got, "transactions": 20, "ready_us": ready, "latency_us": elapsed.Microseconds() / 20, "requests_s": 20 / elapsed.Seconds(), "uid": os.Geteuid(), "authorization": "401/403", "storage": "ephemeral"}) == nil)
}
