package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/registry"
)

func TestInertRegistry(t *testing.T) {
	dir := t.TempDir()
	script := `import os,sys
from pathlib import Path
sys.path.insert(0,str(Path("deploy/evaluation").resolve()))
import sample
os.umask(0o077)
sample.prepare(Path(os.environ["SAMPLE_OUTPUT"]))`
	cmd := exec.CommandContext(t.Context(), "python3", "-IB", "-c", script)
	cmd.Dir = "../../.."
	cmd.Env = append(os.Environ(), "SAMPLE_OUTPUT="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare: %s (%v)", out, err)
	}
	read := func(path string, obj any) {
		b, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil || json.Unmarshal(b, obj) != nil {
			t.Fatalf("bad %s", path)
		}
	}
	save := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var c catalog
	read("server/catalog.json", &c)
	if len(c.Reader) != 64 || len(c.Pull) != 64 || c.Reader == c.Pull || len(c.Objects) != 10 {
		t.Fatal("invalid fixture credentials or routes")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "server/ca.pem"), filepath.Join(dir, "server/key.pem"))
	if err != nil || pair.Leaf.VerifyHostname("krino-sample.test") != nil {
		t.Fatal("bad sample certificate")
	}
	server := httptest.NewTLSServer(c)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	ca := save("test.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	adapt := func(conn *registry.Connection, scope string) {
		var auth map[string]string
		read(scope+"/auth.json", &auth)
		auth["host"] = host
		b, _ := json.Marshal(auth)
		conn.Host = host
		conn.Credential = save(scope+".json", b)
		conn.CA = ca
	}
	var readers []registry.Connection
	read("reader/connections.json", &readers)
	adapt(&readers[0], "reader")
	found := readers[0].Discover(t.Context())
	if found.State != "connected" || len(found.Repositories) != 1 || len(found.Repositories[0].Images) != 2 {
		t.Fatalf("unexpected discovery %+v", found)
	}
	var policy registry.TransferPolicy
	read("grant/policy.json", &policy)
	adapt(&policy.Connections[0], "grant")
	for i := range policy.Grants {
		policy.Grants[i].Origin.Authority = host
	}
	raw, _ := json.Marshal(policy)
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))
	relay, err := registry.NewRelay(raw, pin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range policy.Grants {
		req, _ := json.Marshal(registry.Transfer{Policy: policy.AuditPin, Grant: g})
		response := httptest.NewRecorder()
		relay.ServeHTTP(response, httptest.NewRequest("POST", "/archive", bytes.NewReader(req)))
		if response.Code != 200 || response.Body.Len() < 1000 {
			t.Fatalf("transfer failed %v", response.Code)
		}
	}
	for path, data := range c.Objects {
		if !strings.HasPrefix(path, "pull:") || data == nil {
			continue
		}
		actual := strings.TrimPrefix(path, "pull:")
		if c.Objects["read:"+actual] != nil {
			continue
		}
		req := httptest.NewRequest(http.MethodGet, actual, nil)
		req.Header.Set("Authorization", "Bearer "+c.Reader)
		resp := httptest.NewRecorder()
		c.ServeHTTP(resp, req)
		if resp.Code != 403 {
			t.Fatal("reader granted pull-only path")
		}
	}
	c.Expires = time.Now().Add(-time.Second)
	req := httptest.NewRequest(http.MethodGet, base+"tags/list", nil)
	req.Header.Set("Authorization", "Bearer "+c.Reader)
	resp := httptest.NewRecorder()
	c.ServeHTTP(resp, req)
	if resp.Code != 403 {
		t.Fatal("expired reader accepted")
	}
}
