package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
)

// TestCurrentConsole runs after the signed renewal CLI drill in an isolated
// PostgreSQL cluster. No HTTP parameter selects a database, job or stream.
func TestCurrentConsole(t *testing.T) {
	ctx := t.Context()
	reader := reviewDB(t, "read_a")
	app := reviewDB(t, "app_a")
	load := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(os.Getenv("KRINO_TEST_CONFIG_DIR"), name))
		must(t, err)
		return data
	}
	policy, key := load("scope"), load("producer.pem")
	if _, err := app.ReadStream(ctx, "payments", policy, key); err == nil {
		t.Fatal("manager accepted")
	}
	source, err := reader.ReadStream(ctx, "payments", policy, key)
	must(t, err)
	original, err := source.Read(ctx)
	must(t, err)
	c, clients := fixture(t)
	c.Tenants = c.Tenants[:1]
	c.State = ""
	target := &c.Tenants[0]
	target.Results = ""
	if _, err := configureCurrent(c, source); err == nil {
		t.Fatal("foreign tenant accepted")
	}
	target.ID = "blue"
	if _, err := configureCurrent(c, source); err == nil {
		t.Fatal("writable role accepted")
	}
	var members []member
	for _, m := range target.Members {
		if m.Role == "viewer" || m.Role == "monitor" {
			members = append(members, m)
		}
	}
	target.Members = members
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	c.Port = ln.Addr().(*net.TCPAddr).Port
	srv, err := configureCurrent(c, source)
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(ln, "", "") }()
	defer func() {
		srv.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Error(err)
		}
	}()
	get := func(role, path string, status int, contains string) {
		t.Helper()
		method := "GET"
		if path == "/decision" {
			method = "POST"
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+srv.Addr+path, nil)
		must(t, err)
		res, err := clients[role].Do(req)
		must(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" || !bytes.Contains(data, []byte(contains)) || status >= 400 && bytes.Contains(data, []byte(original.Digest)) {
			t.Fatalf("%s %s returned %d, expected %d and matching content", role, path, res.StatusCode, status)
		}
	}
	get("viewer", "/", 200, original.Digest)
	get("viewer", "/decision", 405, "")
	get("viewer", "/history.json", 404, "")
	get("viewer", "/assessment.json", 404, "")
	get("viewer", "/?stream=other", 403, "")
	get("viewer", "/metrics", 403, "")
	get("monitor", "/", 403, "")
	get("other", "/", 403, "")
	get("monitor", "/ready", 204, "")
	get("monitor", "/metrics", 200, "krino_console_incomplete_runs 0")
	first := "/current/" + original.Digest + "/assessment.json"
	get("viewer", first, 200, "snapshot_authentication")
	// A new signed capture supersedes the visible job immediately.
	block, _ := pem.Decode(load("signing.key"))
	signing, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	must(t, err)
	var snapshot map[string]any
	must(t, json.Unmarshal(load("capture"), &snapshot))
	snapshot["captured_at"] = time.Now().UTC()
	raw, err := json.Marshal(snapshot)
	must(t, err)
	raw = bytes.Replace(raw, []byte(`"status":"complete"`), []byte(`"status":"failed"`), 1)
	sig := ed25519.Sign(signing.(ed25519.PrivateKey), raw)
	budget := platform.Budget{CPU: 100, Memory: 128, Scratch: 1}
	r, err := app.Renew(ctx, "payments", policy, key, sig, platform.Request{Format: "snapshot", Source: raw, Need: budget, Timeout: 300, Attempts: 2})
	must(t, err)
	if !r.Created {
		t.Fatal("expected a new capture")
	}
	get("viewer", "/", 503, "")
	get("monitor", "/ready", 503, "")
	get("viewer", first, 503, "")
	worker, err := reviewDB(t, "work_a").Register(ctx, budget)
	must(t, err)
	state, err := worker.Process(ctx)
	must(t, err)
	if state != "partial" {
		t.Fatal("failure hidden", state)
	}
	must(t, worker.Drain(ctx))
	latest, err := source.Read(ctx)
	must(t, err)
	if latest.Digest == original.Digest || latest.Totals.Gaps != 1 {
		t.Fatal("stale or missing coverage")
	}
	get("viewer", "/", 200, latest.Digest)
	get("viewer", first, 409, "")
	get("viewer", "/current/"+original.Digest+"/assessment.sarif", 409, "")
	get("viewer", "/current/"+latest.Digest+"/assessment.sarif", 200, `"executionSuccessful":false`)
	get("viewer", "/current/"+latest.Digest+"/assessment.json", 200, latest.Digest)
	get("monitor", "/metrics", 200, "krino_console_incomplete_runs 1")
}
