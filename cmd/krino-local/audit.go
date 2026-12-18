package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
)

// One interruptible local evaluation at a time. The private socket carries
// only a pinned selection, bounded status events and a normalized report.
type auditSession struct {
	mu      sync.Mutex
	socket  string
	owner   string
	cancel  context.CancelFunc
	current auditStatus
}
type auditStatus struct {
	ID        string            `json:"id"`
	State     string            `json:"state"`
	Selection audit.Selection   `json:"selection"`
	Engines   map[string]string `json:"engines"`
	Job       string            `json:"job,omitempty"`
}

func (a *auditSession) call(ctx context.Context, selection *audit.Selection) (io.ReadCloser, error) {
	method, path := "GET", "/catalog"
	var body []byte
	if selection != nil {
		method, path = "POST", "/run"
		body, _ = json.Marshal(selection)
	}
	req, e := http.NewRequestWithContext(ctx, method, "http://audit"+path, bytes.NewReader(body))
	if e != nil {
		return nil, invalid
	}
	tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, "unix", a.socket)
	}}
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, invalid
	}
	if res.StatusCode != 200 {
		_ = res.Body.Close()
		return nil, invalid
	}
	return res.Body, nil
}
func (a *auditSession) catalog(parent context.Context) (audit.Catalog, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var c audit.Catalog
	body, e := a.call(ctx, nil)
	if e != nil {
		return c, e
	}
	defer body.Close()
	b, e := io.ReadAll(io.LimitReader(body, 65537))
	if e != nil || len(b) > 65536 || json.Unmarshal(b, &c, json.RejectUnknownMembers(true)) != nil || !audit.Pin.MatchString(c.Policy) || len(c.Images) < 1 || len(c.Images) > 32 || !time.Now().Before(c.Expires) {
		return c, invalid
	}
	for _, i := range c.Images {
		if !i.Valid() {
			return c, invalid
		}
	}
	return c, nil
}
func (s *localService) auditRoute(w http.ResponseWriter, r *http.Request) {
	a := &s.audit
	owner := r.Header.Get("X-Local-Key")
	if r.Header.Get("X-Local-Role") != "analyst" || owner == "" {
		http.Error(w, "Analyst key required", 403)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/local/image-audit" {
		c, e := a.catalog(r.Context())
		if e != nil {
			http.Error(w, "No authorized offline image worker. Ask the operator to stage an approved image and current feeds.", 503)
			return
		}
		send(w, 200, c)
		return
	}
	if id := r.PathValue("id"); id != "" {
		a.mu.Lock()
		defer a.mu.Unlock()
		if id != a.current.ID || a.owner != owner {
			http.NotFound(w, r)
			return
		}
		if r.Method == "POST" {
			if a.cancel == nil || a.current.State != "running" {
				http.Error(w, "No active scan", 409)
				return
			}
			a.current.State = "cancelling"
			a.cancel()
		}
		send(w, 200, a.current)
		return
	}
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	var v audit.Selection
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || json.Unmarshal(b, &v, json.RejectUnknownMembers(true)) != nil || !v.Valid() {
		http.Error(w, "Invalid selection", 422)
		return
	}
	c, e := a.catalog(r.Context())
	if e != nil || v.Policy != c.Policy || !slices.Contains(c.Images, v.Image) {
		http.Error(w, "Image approval unavailable. Refresh the image list.", 403)
		return
	}
	select {
	case s.submit <- struct{}{}:
	default:
		http.Error(w, "Another assessment is being prepared", 409)
		return
	}
	jobs, e := s.history(r.Context())
	if e != nil || len(jobs) >= maxJobs {
		<-s.submit
		http.Error(w, "History unavailable or at capacity", 409)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
	a.mu.Lock()
	a.owner = owner
	a.cancel = cancel
	a.current = auditStatus{ID: strings.ToLower(rand.Text()), State: "running", Selection: v, Engines: map[string]string{}}
	for _, name := range v.Engines {
		a.current.Engines[name] = "queued"
	}
	send(w, 202, a.current)
	a.mu.Unlock()
	go func() {
		defer func() { cancel(); <-s.submit }()
		s.auditRun(ctx, v, c)
	}()
}
func (s *localService) auditRun(ctx context.Context, v audit.Selection, c audit.Catalog) {
	a := &s.audit
	final := "failed"
	var job string
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.current.State == "cancelling" {
			final = "cancelled"
		} else if job == "" && ctx.Err() == context.DeadlineExceeded {
			final = "timed_out"
		}
		for k, status := range a.current.Engines {
			if status == "running" || status == "queued" {
				a.current.Engines[k] = final
			}
		}
		a.current.State = final
		a.current.Job = job
		a.cancel = nil
	}()
	start := time.Now()
	body, e := a.call(ctx, &v)
	if e != nil {
		return
	}
	defer body.Close()
	dec := jsontext.NewDecoder(io.LimitReader(body, 5<<20))
	for range 24 {
		var event audit.Event
		if json.UnmarshalDecode(dec, &event, json.RejectUnknownMembers(true)) != nil {
			return
		}
		if event.Result == nil {
			if !slices.Contains(v.Engines, event.Engine) || !slices.Contains([]string{"queued", "running", "partial", "unavailable", "stale", "unsupported", "failed", "timed_out", "cancelled"}, event.State) {
				return
			}
			a.mu.Lock()
			a.current.Engines[event.Engine] = event.State
			a.mu.Unlock()
			continue
		}
		result := event.Result
		raw, e := result.Snapshot(v, start, time.Now())
		if e != nil || result.Expires.After(c.Expires) {
			return
		}
		for _, run := range result.Runs {
			if run.Status == "partial" && result.Expires.After(c.Feeds[run.Engine]) {
				return
			}
		}
		a.mu.Lock()
		if ctx.Err() != nil {
			a.mu.Unlock()
			return
		}
		a.current.State = "saving"
		for _, run := range result.Runs {
			a.current.Engines[run.Engine] = run.Status
		}
		a.mu.Unlock()
		receipt, e := s.db.Submit(ctx, platform.Request{Format: "snapshot", Source: raw, Feed: policy("offline-packages"), Need: platform.Budget{CPU: 500, Memory: 256}, Timeout: 180, Attempts: 3})
		if e == nil {
			final = "submitted"
			job = receipt.Job
		}
		return
	}
}
