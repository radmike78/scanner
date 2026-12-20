package main

import (
	"archive/tar"
	"bytes"
	"encoding/json/v2"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/apptrial"
	"github.com/radmike78/scanner/pkg/plan"
)

// This profile accepts only the lab wheel pair and a fixed test program.
// The generated archive may only be started by the disposable CI job.
func TestHeldRuntime(t *testing.T) {
	dir := os.Getenv("KRINO_TEST_RUNTIME_DIR")
	if dir == "" {
		t.Skip("requires disposable runtime and pinned lab wheels")
	}
	t.Chdir(dir)
	write := func(name string, data []byte) {
		t.Helper()
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const old = "ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56"
	pins := map[string]string{
		"certifi-2024.6.2-py3-none-any.whl":   old,
		"certifi-2026.11.20-py3-none-any.whl": "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
	}
	files := map[string][]byte{
		"pyproject.toml":    []byte("[project]\nname='freight'\nversion='1.0.0'\ndependencies=['certifi==2024.6.2']\n"),
		"requirements.lock": []byte("certifi==2024.6.2 --hash=sha256:" + old + "\n"),
	}
	targets := map[string][2]string{"certifi": {"2024.6.2", "2026.11.20"}}
	p, _, err := plan.CoordinatePEP621(files, targets)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Add(5 * time.Minute)
	review := map[string]any{"compared_packages": 1, "inputs": p.Inputs, "files": p.Files, "kind": "pypi", "tool": "pip", "research": checksum([]byte("controlled build exercise only")), "targets": targets, "expires": expiry}
	raw := encode(map[string]any{"files": files, "review": review, "pins": pins})
	const app = "import os\nassert os.getuid()==65532\nassert sum(q*p for q,p in [(3,175),(2,225)])==975\nassert 'certifi==2026.11.20 ' in open('requirements.lock').read()\nassert open('certifi/cacert.pem','rb').read().count(b'BEGIN CERTIFICATE')==113\nprint('freight 975 certifi 2026.11.20 roots 113')\n"
	var source bytes.Buffer
	tr := tar.NewWriter(&source)
	if err := tr.WriteHeader(&tar.Header{Name: "freight.py", Mode: 0444, Size: int64(len(app)), Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Write([]byte(app)); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	runtime, err := os.ReadFile("approved-project/runtime.tar")
	if err != nil {
		t.Fatal(err)
	}
	scope := apptrial.BuildScope{Schema: "krino.build/v1", Job: checksum(raw), Entry: "freight.py", Base: os.Getenv("KRINO_TEST_BASE_MANIFEST"), Source: checksum(source.Bytes()), Runtime: checksum(runtime), Expires: expiry, Nonce: checksum([]byte(dir))}
	pin := checksum(encode(scope))
	write("approved-project/job.json", raw)
	write("approved-project/source.tar", source.Bytes())
	write("approved-project/build.json", encode(scope))
	if err := os.Chmod("approved-project", 0500); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRINO_TRIAL_IMAGE", checksum([]byte("test harness")))
	t.Setenv("KRINO_TRIAL_REVISION", strings.Repeat("a", 40))
	t.Setenv("KRINO_PROJECT_PIN", scope.Job)
	t.Setenv("KRINO_BUILD_PIN", pin)
	w, err := configuredWorker()
	if err != nil {
		t.Fatal(err)
	}
	call := func(role, op, ticket, example string) apptrial.Record {
		t.Helper()
		method := "POST"
		if op == "" {
			method = "GET"
		}
		req := httptest.NewRequest(method, "/session", bytes.NewReader(encode(apptrial.Action{Op: op, Ticket: ticket, Example: example})))
		req.Header.Set("X-Role", role)
		req.Header.Set("X-Actor", checksum([]byte(role)))
		out := httptest.NewRecorder()
		w.ServeHTTP(out, req)
		var env apptrial.Envelope
		if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &env) != nil {
			t.Fatal(out.Code)
		}
		record, ok := apptrial.Verify(env, w.Pin())
		if !ok {
			t.Fatal("signed record")
		}
		if record.State == "held" {
			write("evidence.json", out.Body.Bytes())
		}
		return record
	}
	r := call("analyst", "", "", "")
	r = call("analyst", "request", r.Ticket, "build")
	if r.BuildPin != pin || r.State != "pending" {
		t.Fatal("pending request")
	}
	r = call("approver", "approve", r.Ticket, "")
	deadline := time.Now().Add(100 * time.Second)
	for r.State == "running" && time.Now().Before(deadline) {
		time.Sleep(150 * time.Millisecond)
		r = call("approver", "", "", "")
	}
	var receipt apptrial.BuildReceipt
	if r.State != "held" || json.Unmarshal(r.Output, &receipt) != nil || receipt.Pin != pin || receipt.Approval != r.Ticket || receipt.Observed["certifi"] != "observed" {
		t.Fatal("invalid outcome", r.State)
	}
	for name, h := range map[string]string{"components.json": receipt.Components, "held.tar": receipt.Archive, "inventory.json": receipt.Inventory, "resolution.json": receipt.Resolution} {
		b, e := os.ReadFile("candidates/" + pin + "/" + name)
		if e != nil || checksum(b) != h {
			t.Fatal("unbound file", name)
		}
	}
	if _, err := configuredWorker(); err == nil {
		t.Fatal("replay across restart")
	}
	write("candidate", []byte(receipt.Manifest))
	t.Log("held manifest", receipt.Manifest, "archive", receipt.Archive, "observer", w.Pin())
}
