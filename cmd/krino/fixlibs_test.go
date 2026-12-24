package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/finding"
)

// libBundle writes a scan with library findings: the numbers for urllib3
// are the ones a real scan gave.
func libBundle(t *testing.T) string {
	t.Helper()
	found := func(typ, name, version, id, fixed string) finding.Finding {
		return finding.Finding{ID: id + "/" + name, RuleID: id, Category: finding.CategoryVulnerability, FixedVersion: fixed,
			Package: &finding.PackageRef{Name: name, Version: version, Type: typ}}
	}
	b := bundle.Bundle{Findings: []finding.Finding{
		found("python", "urllib3", "1.26.5", "CVE-2023-43804", "1.26.17"),
		found("python", "urllib3", "1.26.5", "CVE-2024-37891", "1.26.19"),
		found("python", "urllib3", "1.26.5", "CVE-2025-50181", "2.5.0"),
		found("npm", "lodash", "4.17.15", "CVE-2021-23337", "4.17.21"),
		found("python", "pip", "24.2", "CVE-2025-8869", "25.3"),
		found("python", "hidden", "1.0.0", "CVE-2026-1", "1.0.1"),
	}}
	p := filepath.Join(t.TempDir(), "scan.json")
	var buf bytes.Buffer
	if err := b.Write(&buf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const reqs = "# web\nflask==3.0.0\nurllib3==1.26.5  # pinned for the old proxy\nrequests>=2.0\n"
const pkgJSON = "{\n  \"name\": \"shop\",\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\"\n  }\n}\n"

func tree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"requirements.txt":                     reqs,
		"web/package.json":                     pkgJSON,
		"web/node_modules/lodash/package.json": pkgJSON,
		".git/requirements.txt":                reqs,
		"notes.txt":                            "urllib3==1.26.5\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Without --write it says what it would do and changes nothing.
func TestFixLibrariesShowsTheChangeBeforeMakingIt(t *testing.T) {
	dir, scan := tree(t), libBundle(t)
	var out bytes.Buffer
	if err := fixLibraries([]string{"--bundle", scan, "--dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"line 3: urllib3 1.26.5 → 1.26.19. Closes CVE-2023-43804, CVE-2024-37891.",
		"1 vulnerability is left open, because it is fixed only in a new major version: CVE-2025-50181.",
		"line 4: lodash 4.17.15 → 4.17.21. Closes CVE-2021-23337.",
		"pip 24.2 comes with Python in the image",
		"hidden 1.0.0 → 1.0.1: no file names it",
		"package-lock.json was not changed",
		"Nothing was written. Run again with --write to change 2 files.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the output does not say %q:\n%s", want, text)
		}
	}
	if read(t, filepath.Join(dir, "requirements.txt")) != reqs || read(t, filepath.Join(dir, "web", "package.json")) != pkgJSON {
		t.Error("a file was changed without --write")
	}
}

// With --write it changes the version numbers, and only in the
// application's own files.
func TestFixLibrariesWritesOnlyTheApplicationsOwnFiles(t *testing.T) {
	dir, scan := tree(t), libBundle(t)
	var out bytes.Buffer
	if err := fixLibraries([]string{"--bundle", scan, "--dir", dir, "--write"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(dir, "requirements.txt")); got != strings.Replace(reqs, "1.26.5", "1.26.19", 1) {
		t.Errorf("requirements.txt = %q", got)
	}
	if got := read(t, filepath.Join(dir, "web", "package.json")); got != strings.Replace(pkgJSON, "4.17.15", "4.17.21", 1) {
		t.Errorf("package.json = %q", got)
	}
	for _, untouched := range []string{"web/node_modules/lodash/package.json", ".git/requirements.txt", "notes.txt"} {
		if got := read(t, filepath.Join(dir, filepath.FromSlash(untouched))); strings.Contains(got, "1.26.19") || strings.Contains(got, "4.17.21") {
			t.Errorf("%s was changed", untouched)
		}
	}
	if !strings.Contains(out.String(), "2 files were changed. Update 2 libraries to close 3 vulnerabilities.") {
		t.Errorf("output:\n%s", out.String())
	}
	// A second run finds nothing left to do.
	out.Reset()
	if err := fixLibraries([]string{"--bundle", scan, "--dir", dir, "--write"}, &out); err != nil || !strings.Contains(out.String(), "No file was changed.") {
		t.Errorf("second run: %v\n%s", err, out.String())
	}
}

// A new major version is taken only when it is asked for.
func TestFixLibrariesTakesANewMajorVersionOnlyWhenAsked(t *testing.T) {
	dir, scan := tree(t), libBundle(t)
	var out bytes.Buffer
	if err := fixLibraries([]string{"--bundle", scan, "--dir", dir, "--allow-major"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "urllib3 1.26.5 → 2.5.0. Closes CVE-2023-43804, CVE-2024-37891, CVE-2025-50181.") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestFixLibrariesRefusesWhatItCannotDo(t *testing.T) {
	dir, scan := tree(t), libBundle(t)
	for _, args := range [][]string{
		{"--dir", dir},
		{"--bundle", scan},
		{"--bundle", scan, "--dir", dir, "--github", "acme/app", "--file", "requirements.txt"},
		{"--bundle", scan, "--github", "acme/app"},
		{"--bundle", scan, "--github", "acme/app", "--file", "requirements.txt", "--write"},
	} {
		if err := fixLibraries(args, io.Discard); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("%v: %v", args, err)
		}
	}
	t.Setenv("GITHUB_TOKEN", "t")
	err := fixLibraries([]string{"--bundle", scan, "--github", "acme/app", "--file", "Dockerfile", "--github-api", "http://127.0.0.1:1"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "Dockerfile is not a file Krino changes") {
		t.Errorf("a file it does not change: %v", err)
	}
}

// hub stands in for GitHub: it serves two files at a commit and records
// what is asked of it.
type hub struct {
	sync.Mutex
	calls  []string
	bodies map[string]map[string]any
}

func (h *hub) serve(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.Lock()
		defer h.Unlock()
		key := r.Method + " " + r.URL.Path
		h.calls = append(h.calls, key)
		if r.Body != nil && r.Method != http.MethodGet {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if h.bodies == nil {
				h.bodies = map[string]map[string]any{}
			}
			h.bodies[key] = body
		}
		file := func(text string) string {
			return `{"type":"file","sha":"blob","encoding":"base64","content":"` + base64.StdEncoding.EncodeToString([]byte(text)) + `"}`
		}
		w.Header().Set("Content-Type", "application/json")
		switch key {
		case "GET /repos/acme/app":
			_, _ = io.WriteString(w, `{"default_branch":"main"}`)
		case "GET /repos/acme/app/git/ref/heads/main":
			_, _ = io.WriteString(w, `{"object":{"sha":"basesha"}}`)
		case "GET /repos/acme/app/contents/requirements.txt":
			if r.URL.Query().Get("ref") != "basesha" {
				t.Errorf("the file was read at %q, not at the base commit", r.URL.Query().Get("ref"))
			}
			_, _ = io.WriteString(w, file(reqs))
		case "GET /repos/acme/app/contents/web/package.json":
			_, _ = io.WriteString(w, file(pkgJSON))
		case "GET /repos/acme/app/pulls":
			_, _ = io.WriteString(w, `[]`)
		case "GET /repos/acme/app/git/commits/basesha":
			_, _ = io.WriteString(w, `{"tree":{"sha":"basetree"}}`)
		case "POST /repos/acme/app/git/trees":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"sha":"newtree"}`)
		case "POST /repos/acme/app/git/commits":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"sha":"newcommit"}`)
		case "POST /repos/acme/app/git/refs":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{}`)
		case "POST /repos/acme/app/pulls":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"number":7,"html_url":"https://github.example/acme/app/pull/7"}`)
		case "POST /repos/acme/app/issues/7/labels":
			_, _ = io.WriteString(w, `[]`)
		default:
			t.Errorf("an unexpected call: %s", key)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (h *hub) wrote() bool {
	h.Lock()
	defer h.Unlock()
	for _, c := range h.calls {
		if !strings.HasPrefix(c, "GET ") {
			return true
		}
	}
	return false
}

// A dry run reads, prints and sends nothing.
func TestFixLibrariesDryRunSendsNothing(t *testing.T) {
	h := &hub{}
	api := h.serve(t)
	t.Setenv("GITHUB_TOKEN", "t")
	var out bytes.Buffer
	err := fixLibraries([]string{"--bundle", libBundle(t), "--github", "acme/app", "--file", "requirements.txt", "--file", "web/package.json", "--github-api", api, "--dry-run"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if h.wrote() {
		t.Errorf("a dry run wrote: %v", h.calls)
	}
	if !strings.Contains(out.String(), "Nothing was sent. This would open a pull request against acme/app (main) from the branch krino/fix-libraries-") {
		t.Errorf("output:\n%s", out.String())
	}
}

// The real thing is one commit on a branch of its own and one pull
// request. Nothing is merged.
func TestFixLibrariesOpensOnePullRequest(t *testing.T) {
	h := &hub{}
	api := h.serve(t)
	t.Setenv("GITHUB_TOKEN", "t")
	var out bytes.Buffer
	err := fixLibraries([]string{"--bundle", libBundle(t), "--github", "acme/app", "--file", "requirements.txt", "--file", "web/package.json", "--github-api", api}, &out)
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := h.bodies["POST /repos/acme/app/git/trees"]["tree"].([]any)
	if len(entries) != 2 {
		t.Fatalf("tree = %v", h.bodies["POST /repos/acme/app/git/trees"])
	}
	if first := entries[0].(map[string]any); first["path"] != "requirements.txt" || first["content"] != strings.Replace(reqs, "1.26.5", "1.26.19", 1) {
		t.Errorf("first file = %v", first)
	}
	if parents := h.bodies["POST /repos/acme/app/git/commits"]["parents"].([]any); len(parents) != 1 || parents[0] != "basesha" {
		t.Errorf("the commit is not on the commit the files were read at: %v", parents)
	}
	pr := h.bodies["POST /repos/acme/app/pulls"]
	body, _ := pr["body"].(string)
	if pr["title"] != "Update 2 libraries to close 3 vulnerabilities" || pr["base"] != "main" || !strings.HasPrefix(pr["head"].(string), "krino/fix-libraries-") {
		t.Errorf("pull request = %v", pr)
	}
	for _, want := range []string{"urllib3 1.26.5 → 1.26.19", "CVE-2025-50181", "package-lock.json was not changed", "Left for a person"} {
		if !strings.Contains(body, want) {
			t.Errorf("the pull request does not say %q:\n%s", want, body)
		}
	}
	for _, c := range h.calls {
		if strings.Contains(c, "/merge") || strings.HasPrefix(c, "PUT") || strings.HasPrefix(c, "PATCH") || strings.HasPrefix(c, "DELETE") {
			t.Errorf("it made a %q call", c)
		}
	}
	if !strings.Contains(out.String(), "Opened https://github.example/acme/app/pull/7") || !strings.Contains(out.String(), "Krino does not merge it.") {
		t.Errorf("output:\n%s", out.String())
	}
}
