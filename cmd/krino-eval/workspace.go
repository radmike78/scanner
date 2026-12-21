package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"
)

var registryPairPath = regexp.MustCompile(`^/local/registry-pair/[a-z][a-z0-9_-]{0,47}$`)
var localPath = regexp.MustCompile(`^/local/([a-z0-9-]+/)*[a-z0-9-]*([.][a-z]+)?$`)

// The browser cannot supply a destination, forwarding headers or identity.
// Only this private Unix socket connects the two unprivileged containers.
func processor() *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", "/channel/private/api.sock")
	}, MaxConnsPerHost: 6, IdleConnTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second}
}

//go:embed workspace.html
var workspaceHTML string

//go:embed workspace.css
var workspaceStyle string

//go:embed image-review.js
var imageReviewScript string

//go:embed inventory.js
var inventoryScript string

//go:embed build-inventory.js
var buildInventoryScript string

//go:embed exercise.js
var exerciseScript string

//go:embed material.js
var materialScript string

//go:embed sources.js
var sourcesScript string

//go:embed project.js
var projectScript string

//go:embed fleet-export.js
var fleetScript string

//go:embed fleet-export.css
var fleetStyles string

//go:embed manifest.js
var manifestScript string

//go:embed scan-review.js
var scanReviewScript string

//go:embed paired-findings.js
var findingScript string

//go:embed history.js
var historyScript string

//go:embed delivery.js
var deliveryScript string

//go:embed workspace.js
var workspaceScript string

var resources = map[string]struct{ kind, content string }{
	"/local/":              {"text/html; charset=utf-8", workspaceHTML},
	"/local/workspace.css": {"text/css", workspaceStyle + "\n" + fleetStyles},
	"/local/workspace.js":  {"text/javascript", inventoryScript + "\n" + buildInventoryScript + "\n" + exerciseScript + "\n" + fleetScript + "\n" + manifestScript + "\n" + materialScript + "\n" + sourcesScript + "\n" + projectScript + "\n" + imageReviewScript + "\n" + scanReviewScript + "\n" + findingScript + "\n" + historyScript + "\n" + deliveryScript + "\n" + workspaceScript},
}

func forward(w http.ResponseWriter, r *http.Request, transport *http.Transport, path, role, credential string) {
	if (!localPath.MatchString(path) && !registryPairPath.MatchString(path)) || len(path) > 180 || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	if asset, ok := resources[path]; ok && r.Method == "GET" {
		w.Header().Set("Content-Type", asset.kind)
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		if _, err := io.WriteString(w, asset.content); err != nil {
			return
		}
		return
	}
	var body io.Reader
	if r.Method == "POST" {
		if r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Krino-Intent") != "local" {
			http.Error(w, "Invalid local request", 403)
			return
		}
		limit := int64(4096)
		if path == "/local/project" || path == "/local/kube-inventory" {
			limit = 2 << 20
		}
		if path == "/local/scan-queue" {
			limit = 128 << 10
		}
		if path == "/local/submit" {
			limit = 6 << 20
		}
		if r.ContentLength < 1 || r.ContentLength > limit {
			http.Error(w, "Invalid request size", 413)
			return
		}
		body = http.MaxBytesReader(w, r.Body, limit)
	} else if r.Method != "GET" {
		http.Error(w, "Method unavailable", 405)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, "http://processor", body)
	if err != nil {
		http.Error(w, "Invalid path", 400)
		return
	}
	req.URL.Path = path
	req.Header.Set("X-Local-Role", role)
	req.Header.Set("X-Local-Key", fmt.Sprintf("%x", sha256.Sum256([]byte(credential))))
	res, err := transport.RoundTrip(req)
	if err != nil {
		http.Error(w, "Assessment worker unavailable. Check quickstart status and logs.", 503)
		return
	}
	defer func() {
		if res.Body.Close() != nil {
			return
		}
	}()
	for _, name := range []string{"Content-Type", "Content-Disposition"} {
		if value := res.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(res.StatusCode)
	if _, err = io.Copy(w, res.Body); err != nil {
		return
	}
}

// Only the running gateway may wake schedules for its current analyst. No
// browser route, persistent cookie, credential or user-supplied destination.
func scanClock(ctx context.Context, transport *http.Transport, session string) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := wakeScans(ctx, transport, session); err != nil {
				continue
			}
		}
	}
}

func wakeScans(parent context.Context, transport *http.Transport, session string) error {
	ctx, cancel := context.WithTimeout(parent, 7*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "POST", "http://processor/internal/scan-clock", nil)
	if e != nil {
		return e
	}
	req.Header.Set("X-Local-Role", "analyst")
	req.Header.Set("X-Local-Key", fmt.Sprintf("%x", sha256.Sum256([]byte(session))))
	res, e := transport.RoundTrip(req)
	if e != nil {
		return e
	}
	return res.Body.Close()
}
