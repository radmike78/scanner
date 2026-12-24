package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	plain "github.com/radmike78/scanner/pkg/explain"
)

// A library is fixed where the application is built from. From the
// console that is a pull request to a repository an administrator has
// connected: shown first, sent only when asked, and never merged.
func TestLibraryUpdatesAreProposedFromTheConsole(t *testing.T) {
	h := &hub{}
	api := h.serve(t)
	scan, err := os.ReadFile(libBundle(t))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	u := startUI(t, dir, func(_ context.Context, args []string, _ io.Writer, done func(*plain.Report) error) error {
		for i, a := range args {
			if a == "--output" {
				if err := os.WriteFile(args[i+1], scan, 0o600); err != nil {
					return err
				}
			}
		}
		return done(uiReport())
	})
	u.signIn()
	connectHub(t, u.s.opt.file, api)

	code, body := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/web:1.0"}`, nil)
	if code != http.StatusAccepted {
		t.Fatal(code, body)
	}
	var started struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &started)
	sc := u.wait(started.ID, "done")
	if sc.Libraries == 0 {
		t.Fatal("the scan does not say it has libraries to update")
	}
	_, state := u.do("GET", "/api/state", "", nil)
	if !strings.Contains(state, `"repositories":["shop"]`) {
		t.Fatalf("the page is not told which repository is connected: %s", state)
	}

	// Asked what would change, it reads and sends nothing.
	path := "/api/scans/" + started.ID + "/libraries"
	code, body = u.do("POST", path, `{"repository":"shop"}`, nil)
	if code != 200 || !strings.Contains(body, "urllib3 1.26.5 → 1.26.19") || !strings.Contains(body, `"files":2`) {
		t.Fatalf("what would change: %d %s", code, body)
	}
	if h.wrote() {
		t.Fatalf("looking at the change wrote to the repository: %v", h.calls)
	}
	if strings.Contains(body, "--allow-major") || strings.Contains(body, "Nothing was sent") {
		t.Fatalf("the page is told about command-line options: %s", body)
	}
	record, _ := os.ReadFile(filepath.Join(dir, uiActivityFile))
	if bytes.Contains(record, []byte("proposed library updates")) {
		t.Fatal("looking at the change was recorded as a proposal")
	}

	// Asked to propose it, it opens one pull request and merges nothing.
	code, body = u.do("POST", path, `{"repository":"shop","propose":true}`, nil)
	if code != 200 || !strings.Contains(body, `"url":"https://github.example/acme/app/pull/7"`) || !strings.Contains(body, `"proposed":true`) {
		t.Fatalf("the proposal: %d %s", code, body)
	}
	if h.bodies["POST /repos/acme/app/pulls"]["title"] != "Update 2 libraries to close 3 vulnerabilities" {
		t.Fatalf("pull request = %v", h.bodies["POST /repos/acme/app/pulls"])
	}
	for _, c := range h.calls {
		if strings.Contains(c, "/merge") || strings.HasPrefix(c, "PUT") || strings.HasPrefix(c, "PATCH") || strings.HasPrefix(c, "DELETE") {
			t.Errorf("it made a %q call", c)
		}
	}
	record, _ = os.ReadFile(filepath.Join(dir, uiActivityFile))
	for _, want := range []string{"proposed library updates", "opened a pull request", "https://github.example/acme/app/pull/7", "acme/app"} {
		if !bytes.Contains(record, []byte(want)) {
			t.Fatalf("the record does not hold %q:\n%s", want, record)
		}
	}

	// The request names a connection and nothing else: not a repository,
	// a file or an address of its own.
	for _, bad := range []string{
		`{"repository":"acme/other"}`,
		`{"repository":"shop","files":["Dockerfile"]}`,
		`{"repository":"shop","api":"http://attacker.example"}`,
		`{"repository":""}`,
	} {
		if code, _ := u.do("POST", path, bad, nil); code != http.StatusBadRequest {
			t.Fatalf("%s was answered %d", bad, code)
		}
	}
}
