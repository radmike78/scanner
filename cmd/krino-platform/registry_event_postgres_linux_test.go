package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/registry"
)

// The isolated PostgreSQL fixture also exercises the actual discovery client,
// scheduling boundary, manager membership and per-connection minimum interval.
func TestRegistryEventPostgres(t *testing.T) {
	dir := os.Getenv("KRINO_TEST_CONFIG_DIR")
	if dir == "" || os.Getenv("KRINO_TEST_SOCKET") != filepath.Join(dir, "socket") || os.Getenv("PGHOST") != filepath.Join(dir, "socket") {
		t.Skip("use scripts/test_platform.sh for disposable PostgreSQL")
	}
	ctx := t.Context()
	digest := func(body string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))) }
	config := `{"os":"linux","architecture":"amd64"}`
	manifest := fmt.Sprintf(`{"schemaVersion":2,"config":{"size":%d,"digest":"%s"},"layers":[]}`, len(config), digest(config))
	replacement := manifest + "\n"
	var moved atomic.Bool
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v2/tool/tags/list":
			fmt.Fprint(w, `{"name":"tool","tags":["release"]}`)
		case "/v2/tool/manifests/release":
			if moved.Load() {
				fmt.Fprint(w, replacement)
			} else {
				fmt.Fprint(w, manifest)
			}
		case "/v2/tool/blobs/" + digest(config):
			fmt.Fprint(w, config)
		default:
			t.Errorf("unexpected registry request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "registry.pem")
	stageEventFile(t, ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	c := registry.Connection{ID: "pushfixture", Host: strings.TrimPrefix(srv.URL, "https://"), Tenant: "blue", Rate: 50, Page: 20, Repositories: []string{"tool"}, CA: ca, Interval: 900}
	sources := []registry.Connection{c}
	input := filepath.Join(t.TempDir(), "connections")
	stageEventFile(t, input, eventJSON(t, sources))
	f, _, event, key := registryFixture(t, sources)
	invoke := func(login string, want string) {
		t.Helper()
		var out bytes.Buffer
		err := run(ctx, []string{"registry-event", "--config", filepath.Join(dir, login), "--input", input, "--policy", f.policy, "--event", f.event, "--signature", f.signature}, &out)
		if want == "" {
			if err == nil || out.Len() != 0 {
				t.Fatal("unexpected event admission", login, out.String())
			}
			return
		}
		if err != nil || strings.TrimSpace(out.String()) != fmt.Sprintf(`{"pushfixture":"%s"}`, want) {
			t.Fatal(err, out.String())
		}
	}
	for _, login := range []string{"app_b", "read_a", "work_a"} {
		invoke(login, "")
	}
	invoke("app_a", "connected")
	invoke("app_a", "")
	event.ID = "tooearly"
	f.sign(t, event, key)
	invoke("app_a", "not_due_or_busy")
	if requests.Load() != 3 {
		t.Fatal("unexpected reads", requests.Load())
	}
	manager, err := platform.Open(ctx, filepath.Join(dir, "app_a"))
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	owner := fmt.Sprintf("%x", sha256.Sum256([]byte("pushfixture owner")))
	history, err := manager.List(ctx, "registry-pair", c.ID, 0)
	var captures []struct {
		Seq int64 `json:"seq"`
	}
	if err != nil || json.Unmarshal(history, &captures) != nil || len(captures) != 1 {
		t.Fatal("missing registry capture", err)
	}
	first := imageaudit.Image{Application: "Tool", Digest: digest(manifest), Platform: "linux/amd64"}
	next := first
	next.Digest = digest(replacement)
	link := platform.ScanLink{Registry: c.ID, Authority: c.Host, Repository: "tool", Capture: fmt.Sprint(captures[0].Seq), Image: registry.Image{Digest: first.Digest, Platform: first.Platform, Tag: "release"}}
	selection := imageaudit.Selection{Policy: owner, Image: first, Engines: []string{"krino"}, Mode: "adaptive"}
	plan := platform.ScanPlan{Request: platform.ScanRequest{Selection: selection, Links: []platform.ScanLink{link}}, Count: 1, Successor: &next}
	id, err := manager.AddScanRule(ctx, owner, plan, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Advance only this fixture's poll deadline under the disposable DBA.
	moved.Store(true)
	if out, err := exec.CommandContext(ctx, "psql", "-Xq", "-v", "ON_ERROR_STOP=1", "-d", "platform", "-c",
		"UPDATE krino.catalogs SET due=clock_timestamp() WHERE tenant='blue' AND id='pushfixture'").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	invoke("app_a", "") // busy deliveries remain consumed
	event.ID = "next"
	f.sign(t, event, key)
	invoke("app_a", "connected")
	invoke("app_a", "")
	if requests.Load() != 6 {
		t.Fatal("unexpected reads", requests.Load())
	}
	if rows, err := manager.Scans(ctx, owner, "", false); err != nil || len(rows) != 0 {
		t.Fatal("notification submitted a job", err)
	}
	rules, err := manager.ScanRules(ctx, owner, "")
	if err != nil || len(rules) != 1 || rules[0].ID != id {
		t.Fatal("rule missing", err)
	}
	for range 2 {
		if err := manager.TickScanRule(ctx, owner, rules[0], true); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := manager.Scans(ctx, owner, "", false)
	if err != nil || len(rows) != 1 || rows[0].Selection.Image != next {
		t.Fatal("successor not queued exactly once", err)
	}
	if _, err := manager.Scans(ctx, owner, rows[0].ID, true); err != nil {
		t.Fatal(err)
	}
}
