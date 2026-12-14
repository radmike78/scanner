package console

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/radmike78/scanner/internal/platform"
)

func reviewDB(t *testing.T, login string) *platform.Store {
	t.Helper()
	dir := os.Getenv("KRINO_TEST_CONFIG_DIR")
	if dir == "" || os.Getenv("KRINO_TEST_JOB") == "" {
		t.Skip("use scripts/test_platform.sh")
	}
	s, err := platform.Open(t.Context(), filepath.Join(dir, login))
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestDatabaseConsole(t *testing.T) {
	ctx := t.Context()
	job := os.Getenv("KRINO_TEST_JOB")
	db := reviewDB(t, "review_a")
	for _, name := range []string{"review_b", "read_a", "app_a", "work_a"} {
		if _, err := reviewDB(t, name).Reviews(ctx, job); err == nil {
			t.Fatal("unauthorized review", name)
		}
	}
	backend, err := db.Reviews(ctx, job)
	must(t, err)
	c, clients := fixture(t)
	c.State = ""
	c.Tenants = c.Tenants[:1]
	c.Tenants[0].Results = ""
	if _, err := configureBackend(c, backend); err == nil {
		t.Fatal("tenant mismatch")
	}
	c.Tenants[0].ID = "blue"
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	c.Port = ln.Addr().(*net.TCPAddr).Port
	server, err := configureBackend(c, backend)
	must(t, err)
	base := "https://" + server.Addr
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(ln, "", "") }()
	defer func() {
		server.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	analyst := c.Tenants[0].Members[1]
	approver := c.Tenants[0].Members[2]
	openPeer := func() *workspace {
		peer, err := reviewDB(t, "review_a").Reviews(ctx, job)
		must(t, err)
		srv, err := configureBackend(c, peer)
		must(t, err)
		return srv.Handler.(*service).users[analyst.Key].ws
	}
	ws := openPeer()
	if len(ws.sources) != 5 {
		t.Fatal("missing original reports")
	}
	request := func(who, path string, d *decision, status int) []byte {
		t.Helper()
		method := "GET"
		var body []byte
		if d != nil {
			method = "POST"
			var err error
			body, err = json.Marshal(d)
			must(t, err)
		}
		req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
		must(t, err)
		req.Header.Set("Origin", base)
		req.Header.Set("X-Krino-Intent", "review")
		req.Header.Set("Content-Type", "application/json")
		res, err := clients[who].Do(req)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("%s %s: got %d, want %d", who, path, res.StatusCode, status)
		}
		data, err := io.ReadAll(res.Body)
		must(t, err)
		return data
	}
	request("monitor", "/ready", nil, 204)
	index, revision := 0, 0
	d := decision{Index: &index, Revision: &revision, Action: "request", Digest: ws.portfolio.Digest, Subject: subject(ws.portfolio.Findings[0]), Reason: "Synthetic review"}
	request("viewer", "/decision", &d, 403)
	request("analyst", "/decision", &d, 200)
	request("analyst", "/decision", &d, 409)
	if _, err := ws.decide(analyst, d); err != errTransition || len(ws.events) != 0 {
		t.Fatal("stale instance committed", err)
	}
	must(t, ws.sync(ctx))
	revision = 1
	d.Action = "approve"
	_, err = ws.decide(approver, d)
	must(t, err)
	history := request("viewer", "/history.json", nil, 200)
	if !bytes.Contains(history, []byte("approve")) || bytes.Contains(history, []byte(analyst.Key)) {
		t.Fatal("bad history")
	}
	restarted := openPeer()
	if len(restarted.events) != 2 || restarted.last[0].Action != "approve" {
		t.Fatal("lost review")
	}
	path := filepath.Join(t.TempDir(), "console.json")
	save := func() { data, err := json.Marshal(c); must(t, err); must(t, os.WriteFile(path, data, 0600)) }
	save()
	raw, err := ExportDatabaseCheckpoint(path, backend)
	must(t, err)
	var anchor Checkpoint
	must(t, json.Unmarshal([]byte(raw), &anchor))
	if anchor.Events != 2 {
		t.Fatal("bad checkpoint count")
	}
	c.Tenants[0].Checkpoint = &anchor
	save()
	_, err = ExportDatabaseCheckpoint(path, backend)
	must(t, err)
	candidate := "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	order, err := DatabaseTestOrder(path, backend, 0, candidate)
	must(t, err)
	if order.Tenant != "blue" || order.Snapshot != ws.portfolio.Digest || order.Checkpoint != anchor {
		t.Fatal("wrong order")
	}
	if _, err := DatabaseTestOrder(path, backend, 0, order.Baseline); err == nil {
		t.Fatal("unchanged candidate")
	}
	if _, err := DatabaseTestOrder(path, backend, 1, candidate); err == nil {
		t.Fatal("wrong finding")
	}
	anchor.SHA256 = "invalid"
	save()
	if _, err := DatabaseTestOrder(path, backend, 0, candidate); err == nil {
		t.Fatal("wrong checkpoint")
	}
	save()
	if _, err = ExportDatabaseCheckpoint(path, backend); err == nil {
		t.Fatal("accepted wrong prior checkpoint")
	}
	db.Close()
	request("monitor", "/ready", nil, 503)
	request("viewer", "/", nil, 503)
}

func TestRestoredReviews(t *testing.T) {
	backend, err := reviewDB(t, "recovered-review_a").Reviews(t.Context(), os.Getenv("KRINO_TEST_JOB"))
	must(t, err)
	rows, err := backend.Since(t.Context(), 0)
	must(t, err)
	if len(rows) != 2 || !bytes.Contains(rows[1], []byte("approve")) {
		t.Fatal("lost approval after restore")
	}
}
