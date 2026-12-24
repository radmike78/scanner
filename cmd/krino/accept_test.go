package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/access"
)

// A risk accepted from a terminal is the same risk the console shows, and
// one accepted in the console is listed at a terminal: there is one list.
func TestRisksAreAcceptedFromATerminal(t *testing.T) {
	dir := t.TempDir()
	until := time.Now().UTC().AddDate(0, 2, 0).Format("2006-01-02")
	var out bytes.Buffer
	run := func(args ...string) error {
		out.Reset()
		return acceptCmd(&out, append(args, "--dir", dir))
	}
	if err := run("list"); err != nil || !strings.Contains(out.String(), "No risks are accepted") {
		t.Fatalf("an empty list: %v %q", err, out.String())
	}
	// What is refused, and why.
	for _, bad := range [][]string{
		{"add", "--vulnerability", "CVE-2026-1234", "--reason", "Not reachable from outside the cluster.", "--owner", "Platform team"},
		{"add", "--vulnerability", "CVE-2026-1234", "--reason", "short", "--owner", "Platform team", "--until", until},
		{"add", "--vulnerability", "curl", "--reason", "Not reachable from outside the cluster.", "--owner", "Platform team", "--until", until},
		{"add", "--vulnerability", "CVE-2026-1234", "--reason", "Not reachable from outside the cluster.", "--until", until},
		{"add", "--vulnerability", "CVE-2026-1234", "--reason", "Not reachable from outside the cluster.", "--owner", "Platform team", "--until", "2020-01-01"},
		{"add", "--vulnerability", "CVE-2026-1234", "--reason", "Not reachable from outside the cluster.", "--owner", "Platform team", "--until", time.Now().AddDate(3, 0, 0).Format("2006-01-02")},
		{"remove", "not-an-id"},
		{"remove", "0123456789abcdef"},
		{"frobnicate"},
	} {
		if err := run(bad...); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	if list, _ := accept.Read(acceptedPath(dir)); len(list) != 0 {
		t.Fatalf("a refused risk was kept: %+v", list)
	}

	if err := run("add", "--vulnerability", "cve-2026-1234", "--where", "registry.example/shop/web:1.0", "--reason", "Not reachable from outside the cluster.", "--owner", "Platform team", "--until", until); err != nil {
		t.Fatal(err)
	}
	list, err := accept.Read(acceptedPath(dir))
	if err != nil || len(list) != 1 || list[0].Vulnerability != "CVE-2026-1234" || list[0].Where != "registry.example/shop/web" || list[0].By == "" {
		t.Fatalf("what was kept: %v %+v", err, list)
	}
	if info, err := os.Stat(acceptedPath(dir)); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the list can be read by others: %v %v", err, info)
	}
	if err := run("list"); err != nil || !strings.Contains(out.String(), "CVE-2026-1234") || !strings.Contains(out.String(), "Platform team") || !strings.Contains(out.String(), list[0].ID) {
		t.Errorf("list: %v\n%s", err, out.String())
	}
	if err := run("list", "--format", "json"); err != nil {
		t.Fatal(err)
	}
	var asJSON []accept.Risk
	if err := json.Unmarshal(out.Bytes(), &asJSON); err != nil || len(asJSON) != 1 || asJSON[0].ID != list[0].ID {
		t.Errorf("list as JSON: %v %s", err, out.String())
	}

	// The console sees it, and what the console accepts is listed here.
	u := startUI(t, dir, recording(t))
	u.signIn()
	if code, body := u.do("GET", "/api/accepted", "", nil); code != 200 || !strings.Contains(body, list[0].ID) {
		t.Errorf("the console does not show it: %d %s", code, body)
	}
	if code, body := u.do("POST", "/api/accepted", `{"vulnerability":"CVE-2026-0002","reason":"The package is not used by the service.","owner":"Shop team","until":"`+until+`"}`, nil); code != 200 {
		t.Fatalf("accepting in the console: %d %s", code, body)
	}
	if err := run("list"); err != nil || !strings.Contains(out.String(), "CVE-2026-0002") || !strings.Contains(out.String(), "everywhere") {
		t.Errorf("what the console accepted is not listed: %v\n%s", err, out.String())
	}

	// Both decisions are on the one record.
	events, err := (&access.Activity{Path: filepath.Join(dir, uiActivityFile)}).Recent(50)
	if err != nil {
		t.Fatal(err)
	}
	from := map[string]bool{}
	for _, e := range events {
		if e.Action == "accepted a risk" && e.Outcome == "ok" {
			from[e.Target+" "+e.From] = true
		}
	}
	if !from["CVE-2026-1234 command line"] || len(from) != 2 {
		t.Errorf("the record of who accepted what: %v", from)
	}

	if err := run("remove", list[0].ID); err != nil || !strings.Contains(out.String(), "no longer accepted") {
		t.Fatalf("remove: %v %s", err, out.String())
	}
	if left, _ := accept.Read(acceptedPath(dir)); len(left) != 1 || left[0].Vulnerability != "CVE-2026-0002" {
		t.Errorf("after removing one: %+v", left)
	}
}

// An assessment at a terminal leaves out what is accepted without being
// told where the list is, says that it did, and can be told not to.
func TestAnAssessmentFindsTheAcceptedRisks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if path, said := acceptedFor(""); path != "" || said != "" {
		t.Fatalf("with no list: %q %q", path, said)
	}
	var out bytes.Buffer
	until := time.Now().UTC().AddDate(0, 1, 0).Format("2006-01-02")
	if err := acceptCmd(&out, []string{"add", "--vulnerability", "CVE-2026-1234", "--reason", "Not reachable from outside the cluster.", "--owner", "Platform team", "--until", until}); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, ".local", "state", "krino", "console", "accepted.json")
	path, said := acceptedFor("")
	if path != want || !strings.Contains(said, "1 accepted risk is recorded") || !strings.Contains(said, "--accepted none") {
		t.Errorf("the list was not found: %q %q", path, said)
	}
	if path, said := acceptedFor("none"); path != "" || said != "" {
		t.Errorf("--accepted none: %q %q", path, said)
	}
	if path, said := acceptedFor("/somewhere/else.json"); path != "/somewhere/else.json" || said != "" {
		t.Errorf("a list that was named: %q %q", path, said)
	}
}
