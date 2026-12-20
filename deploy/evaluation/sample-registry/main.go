// Command sample-registry serves two inert local exercise images on an isolated Podman bridge.
package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

const base = "/v2/example/minimist/"

type catalog struct {
	Reader, Pull string
	Expires      time.Time
	Objects      map[string][]byte
}

func (c catalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" || !time.Now().Before(c.Expires) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	auth := []byte(r.Header.Get("Authorization"))
	reader := subtle.ConstantTimeCompare(auth, []byte("Bearer "+c.Reader)) == 1
	pull := subtle.ConstantTimeCompare(auth, []byte("Bearer "+c.Pull)) == 1
	if !reader && !pull {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if reader && r.URL.Path == base+"tags/list" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"example/minimist","tags":["1.2.5","1.2.6"]}`))
		return
	}
	if reader {
		if b, ok := c.Objects["read:"+r.URL.Path]; ok {
			serve(w, b)
			return
		}
	} else if b, ok := c.Objects["pull:"+r.URL.Path]; ok {
		serve(w, b)
		return
	}
	w.WriteHeader(http.StatusForbidden)
}

func serve(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", fmt.Sprintf("sha256:%x", sha256.Sum256(data)))
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	_, _ = w.Write(data)
}

func main() {
	raw, err := os.ReadFile("/example/catalog.json")
	var c catalog
	if err != nil || len(raw) > 128<<10 || json.Unmarshal(raw, &c) != nil || len(c.Reader) != 64 || len(c.Pull) != 64 || c.Reader == c.Pull || time.Until(c.Expires) <= 0 || time.Until(c.Expires) > time.Hour {
		os.Exit(1)
	}
	s := &http.Server{Addr: ":5443", Handler: c, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 6 * time.Second, MaxHeaderBytes: 8 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	if s.ListenAndServeTLS("/example/ca.pem", "/example/key.pem") != nil {
		os.Exit(1)
	}
}
