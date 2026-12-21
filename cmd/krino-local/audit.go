package main

import (
	"bytes"
	"context"

	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
)

// One interruptible local evaluation at a time. The private socket carries
// a pinned selection, status, normalized report and optional retention frames.
type auditSession struct {
	socket string
	status func(context.Context, string, string, bool) ([]platform.ScanStatus, error)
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
	if selection != nil && os.Getenv("KRINO_RETAIN") != "" {
		req.Header.Set("X-Krino-Originals", "v1")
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
	for name, issue := range c.MediaIssues {
		if _, ok := c.Identities[name]; !ok {
			return c, invalid
		}
		switch issue {
		case "ecosystem", "reader", "database", "metadata", "matcher", "credential", "listener":
		default:
			return c, invalid
		}
	}
	for name, entry := range c.Identities {
		if !entry.Valid(c.Feeds[name]) || entry.Issued.After(time.Now()) {
			return c, invalid
		}
	}
	for _, i := range c.Images {
		if !i.Valid() {
			return c, invalid
		}
	}
	return c, nil
}

// Schedule only when at least one requested feed and its policy outlive
// the requested delay. Keep the other engines in scope for gap reporting.
func canSchedule(c audit.Catalog, engines []string, start time.Time) bool {
	if !start.Before(c.Expires) {
		return false
	}
	for _, engine := range engines {
		if c.MediaIssues[engine] == "" && start.Before(c.Feeds[engine]) {
			return true
		}
	}
	return false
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
			http.Error(w, "No authorized offline image worker. An administrator must approve image sources and current feeds.", 503)
			return
		}
		send(w, 200, c)
		return
	}
	id := r.PathValue("id")
	if id != "" || r.Method == "GET" && r.URL.Path == "/local/scan-queue" {
		stop := r.Method == "POST"
		if id != "" && !jobID.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		rows, e := a.status(r.Context(), owner, id, false)
		if e != nil {
			http.Error(w, "Queue unavailable", 503)
			return
		}
		if id == "" {
			send(w, 200, rows)
			return
		}
		if len(rows) != 1 {
			http.NotFound(w, r)
			return
		}
		if stop {
			rows, e = a.status(r.Context(), owner, id, true)
			if e != nil || len(rows) != 1 {
				http.Error(w, "No active scan", 409)
				return
			}
		}
		send(w, 200, rows[0])
		return
	}
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	batch := r.URL.Path == "/local/scan-queue"
	var req struct {
		Items []platform.ScanRequest `json:"items"`
		Delay int                    `json:"delay_seconds"`
	}
	var data any = &req
	limit := int64(128 << 10)
	if !batch {
		limit = 4096
		req.Items = make([]platform.ScanRequest, 1)
		data = &req.Items[0].Selection
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if e != nil || json.Unmarshal(b, data, json.RejectUnknownMembers(true)) != nil || len(req.Items) < 1 || len(req.Items) > 32 || req.Delay < 0 || req.Delay > 86400 {
		http.Error(w, "Invalid selection or schedule", 422)
		return
	}
	for _, item := range req.Items {
		if !item.Selection.Valid() || !item.AuthorizedSource() {
			http.Error(w, "Invalid selection", 422)
			return
		}
	}
	c, e := a.catalog(r.Context())
	start := time.Now().Add(time.Duration(req.Delay) * time.Second)
	for _, item := range req.Items {
		v := item.Selection
		if e != nil || v.Policy != c.Policy || !slices.Contains(c.Images, v.Image) {
			http.Error(w, "Image approval unavailable. Refresh the image list.", 403)
			return
		}
		if !canSchedule(c, v.Engines, start) {
			http.Error(w, "No selected scanner has accessible media and approval for this time. Check System health.", 409)
			return
		}
	}
	select {
	case s.submit <- struct{}{}:
		defer func() { <-s.submit }()
	default:
		http.Error(w, "Another submission in progress", 409)
		return
	}
	ids, e := s.db.QueueScans(r.Context(), owner, req.Items, req.Delay, c.Expires)
	if e != nil {
		http.Error(w, "Could not reserve this batch. Check current registry access, duplicate images, approval expiry and history capacity.", 409)
		return
	}
	if batch {
		send(w, 202, ids)
		return
	}
	rows, e := a.status(r.Context(), owner, ids[0], false)
	if e != nil || len(rows) != 1 {
		http.Error(w, "Check the queue before retrying", 503)
		return
	}
	send(w, 202, rows[0])
}

// One consumer per processor. A database fence, not process-local state,
// protects the handoff to the ordinary assessment job.
func runAuditQueue(ctx context.Context, db *platform.Store, socket string) {
	a := auditSession{socket: socket}
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if n, err := db.PendingScans(ctx); err != nil || n == 0 {
			continue
		}
		// Do not consume an attempt on another processor's approved policy.
		// Even without media, let PostgreSQL expire abandoned work.
		var policy string
		if catalog, err := a.catalog(ctx); err == nil {
			policy = catalog.Policy
		}
		c, err := db.ClaimScan(ctx, policy)
		if err == nil && c != nil {
			a.execute(ctx, db, c)
		}
	}
}

func (a *auditSession) execute(parent context.Context, db *platform.Store, c *platform.ScanClaim) {
	ctx, cancel := context.WithTimeout(parent, 170*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				ping, stop := context.WithTimeout(ctx, 3*time.Second)
				ok := db.AdvanceScan(ping, c, "running", nil, nil, "")
				stop()
				if !ok {
					cancel()
					return
				}
			}
		}
	}()
	progress := map[string]string{}
	v := c.Request.Selection
	for _, n := range v.Engines {
		progress[n] = "queued"
	}
	state, raw := a.auditRun(ctx, v, progress, func() bool { return db.AdvanceScan(ctx, c, "running", progress, nil, "") })
	if ctx.Err() == context.DeadlineExceeded {
		state = "timed_out"
		raw = nil
	}
	cancel()
	<-done
	if parent.Err() != nil {
		return
	}
	finish, stop := context.WithTimeout(parent, 5*time.Second)
	defer stop()
	db.AdvanceScan(finish, c, state, progress, raw, platform.SavedRevision(policy("offline-packages")))
}

func (a *auditSession) auditRun(ctx context.Context, v audit.Selection, progress map[string]string, persist func() bool) (string, []byte) {
	c, e := a.catalog(ctx)
	if e != nil {
		return "retry", nil
	}
	if v.Policy != c.Policy || !slices.Contains(c.Images, v.Image) {
		return "blocked", nil
	}
	start := time.Now()
	body, e := a.call(ctx, &v)
	if e != nil {
		return "retry", nil
	}
	defer body.Close()
	limited := &io.LimitedReader{R: body, N: 5 << 20}
	dec := jsontext.NewDecoder(limited)
	for range 24 {
		var event audit.Event
		if e = json.UnmarshalDecode(dec, &event, json.RejectUnknownMembers(true)); e == io.EOF {
			return "retry", nil
		} else if e != nil {
			return "failed", nil
		}
		if event.Result == nil {
			if event.Engine == "" && (event.State == "inventory" || v.Image.Remote() && (event.State == "acquiring" || event.State == "transfer_failed")) {
				for _, n := range v.Engines {
					progress[n] = event.State
				}
				if event.State == "transfer_failed" || !persist() {
					return "failed", nil
				}
				continue
			}
			if !slices.Contains(v.Engines, event.Engine) || !slices.Contains([]string{"queued", "running", "partial", "unavailable", "stale", "unsupported", "failed", "timed_out", "cancelled", "insufficient_resources"}, event.State) {
				return "failed", nil
			}
			progress[event.Engine] = event.State
			if !persist() {
				return "failed", nil
			}
			continue
		}
		result := event.Result
		raw, e := result.Snapshot(v, start, time.Now())
		if e != nil || result.Expires.After(c.Expires) {
			return "failed", nil
		}
		for _, run := range result.Runs {
			if !acceptedRun(c, run, result.Expires) {
				return "failed", nil
			}
			progress[run.Engine] = run.Status
		}
		if vault := os.Getenv("KRINO_RETAIN"); vault != "" {
			// Base64 frames for one inventory (4 MiB) and up to four reports (1 MiB each).
			limited.N += 12 << 20
			if !persist() || retain(ctx, dec, result, raw, filepath.Join(vault, "store/private"), filepath.Join(vault, "keys/key")) != nil {
				return "failed", nil
			}
		}
		return "submitted", raw
	}
	return "failed", nil
}

// Snapshot validation authenticates the selection and checks shape. Bind
// each observation-bearing report to the approved reader and database too.
// Failed or unavailable engines remain gaps, including on mixed selections.
func acceptedRun(c audit.Catalog, run audit.Run, expires time.Time) bool {
	if run.Status != "partial" {
		return true
	}
	identity, ok := c.Identities[run.Engine]
	until := c.Feeds[run.Engine]
	return ok && identity.Valid(until) && run.Version == identity.Reader && run.Feed == identity.Digest && !expires.After(until)
}
