package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/access"
)

// What the Administration page sets can be set from a terminal, on the
// same files, and each way sees what the other did.
func TestTheConsoleIsAdministeredFromATerminal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".local", "state", "krino", "console")
	var out bytes.Buffer
	run := func(cmd func(w *bytes.Buffer, args []string) error, args ...string) error {
		out.Reset()
		return cmd(&out, args)
	}
	settings := func(w *bytes.Buffer, a []string) error { return uiSettingsCmd(w, a) }
	activity := func(w *bytes.Buffer, a []string) error { return uiActivityCmd(w, a) }
	repeat := func(w *bytes.Buffer, a []string) error { return uiRepeatCmd(w, a) }
	papers := func(w *bytes.Buffer, a []string) error { return uiPapersCmd(w, a) }

	// Settings.
	if err := run(settings); err != nil || !strings.Contains(out.String(), "Shortest password") {
		t.Fatalf("settings: %v\n%s", err, out.String())
	}
	if err := run(settings, "set", "--idle-minutes", "45", "--min-password", "16"); err != nil {
		t.Fatal(err)
	}
	if err := run(settings, "set", "--idle-minutes", "1"); err == nil {
		t.Error("signing people out after a minute was accepted")
	}
	if err := run(settings, "set"); err == nil {
		t.Error("setting nothing was accepted")
	}
	st := &access.Store{Path: filepath.Join(dir, uiAccessFile)}
	if got := st.Settings(); got.IdleMinutes != 45 || got.MinPassword != 16 {
		t.Errorf("what was saved: %+v", got)
	}

	// Papers.
	if err := run(papers); err != nil || !strings.Contains(out.String(), "not set: nothing is measured") {
		t.Fatalf("papers: %v\n%s", err, out.String())
	}
	if err := run(papers, "set", "--fedramp-class", "e"); err == nil {
		t.Error("a class there is not was accepted")
	}
	if err := run(papers, "set", "--fedramp-class", "C", "--fedramp-package-uri", "https://example.com/fedramp/overview", "--product", "Shop API"); err != nil {
		t.Fatal(err)
	}
	sheet := filepath.Join(home, "filled.json")
	when := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	body := `{"KRN-AAAA":{"evaluated_at":"` + when + `","likely_exploitable":false,"internet_reachable":false,"rating":2},"KRN-BBBB":{"evaluated_at":"","rating":null}}`
	if err := os.WriteFile(sheet, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(papers, "evaluations", sheet); err != nil || !strings.Contains(out.String(), "1 evaluation on file") {
		t.Fatalf("evaluations: %v\n%s", err, out.String())
	}
	if err := os.WriteFile(sheet, []byte(`{"KRN-AAAA":{"evaluated_at":"`+when+`","rating":9}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(papers, "evaluations", sheet); err == nil {
		t.Error("a rating of 9 was accepted")
	}
	about, err := readPapersAbout(dir)
	if err != nil || about.Class != "c" || about.Product != "Shop API" || len(about.Evaluations) != 1 {
		t.Fatalf("what was saved: %v %+v", err, about)
	}

	// Repeating scans.
	if err := run(repeat, "list"); err != nil || !strings.Contains(out.String(), "No scan repeats") {
		t.Fatalf("repeat list: %v %s", err, out.String())
	}
	if err := run(repeat, "add", "registry.example/shop/web:1.0", "--every", "hour"); err == nil {
		t.Error("a scan every hour was accepted")
	}
	if err := run(repeat, "add", "--cluster", "nowhere"); err == nil {
		t.Error("a cluster that is not connected was accepted")
	}
	if err := run(repeat, "add", "registry.example/shop/web:1.0", "--every", "week"); err != nil {
		t.Fatal(err)
	}
	if err := run(repeat, "add", "registry.example/shop/web:1.0"); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("the same scan twice: %v", err)
	}

	// The console, started afterwards, has all of it.
	u := startUI(t, dir, recording(t))
	u.signIn()
	if _, body := u.do("GET", "/api/settings", "", nil); !strings.Contains(body, `"idle_minutes":45`) {
		t.Errorf("the console's settings: %s", body)
	}
	if _, body := u.do("GET", "/api/papers", "", nil); !strings.Contains(body, `"fedramp_class":"c"`) || !strings.Contains(body, `"evaluations":1`) {
		t.Errorf("the console's papers settings: %s", body)
	}
	_, body = u.do("GET", "/api/repeats", "", nil)
	var listed struct {
		Repeats []struct{ ID, Target, Every string }
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil || len(listed.Repeats) != 1 || listed.Repeats[0].Every != "week" {
		t.Fatalf("the console's repeating scans: %v %s", err, body)
	}
	// It is due at once, and the console starts it.
	u.s.startDue(time.Now().UTC())
	started := ""
	for range 200 {
		u.s.mu.Lock()
		for id, sc := range u.s.scans {
			if sc.Repeat == listed.Repeats[0].ID {
				started = id
			}
		}
		u.s.mu.Unlock()
		if started != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if started == "" {
		t.Fatal("the console did not start a repeating scan set up at a terminal")
	}
	u.wait(started, "done")
	u.s.sending.Wait()

	// The scan the console made is listed at a terminal, with where its
	// files are, so what can be downloaded there can be made here.
	scans := func(w *bytes.Buffer, a []string) error { return uiScansCmd(w, a) }
	if err := run(scans); err != nil || !strings.Contains(out.String(), started) || !strings.Contains(out.String(), "registry.example/shop/web:1.0") {
		t.Fatalf("krino ui scans: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), filepath.Join(dir, started, "bundle.json")) {
		t.Errorf("the list does not say where the scan's files are:\n%s", out.String())
	}
	if _, err := os.Stat(filepath.Join(dir, started, "bundle.json")); err != nil {
		t.Errorf("the file it names is not there: %v", err)
	}
	if err := run(scans, "--format", "csv"); err != nil || !strings.HasPrefix(out.String(), "id,kind,target") || !strings.Contains(out.String(), started) {
		t.Errorf("as CSV: %v\n%s", err, out.String())
	}

	// While the console runs: one more is added from a terminal and seen,
	// and the one the console knows is removed from a terminal.
	if err := run(repeat, "add", "registry.example/shop/api:2.0", "--platform", "linux/arm64", "--mission", "high"); err != nil {
		t.Fatal(err)
	}
	if err := run(repeat, "add", "registry.example/shop/other:1.0", "--platform", "--offline"); err == nil {
		t.Error("a platform that is an option was accepted")
	}
	if _, body := u.do("GET", "/api/repeats", "", nil); !strings.Contains(body, "shop/api:2.0") || !strings.Contains(body, `"platform":"linux/arm64"`) || !strings.Contains(body, `"matters":"high"`) {
		t.Errorf("the console did not see a repeating scan added while it ran: %s", body)
	}
	if err := run(repeat, "remove", listed.Repeats[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, body := u.do("GET", "/api/repeats", "", nil); strings.Contains(body, "shop/web:1.0") {
		t.Errorf("the console still has a repeating scan removed at a terminal: %s", body)
	}
	if err := run(repeat, "remove", listed.Repeats[0].ID); err == nil {
		t.Error("removing it twice worked")
	}
	// A change made in the console is seen at the terminal.
	if code, body := u.do("POST", "/api/papers", `{"fedramp_class":"d","product":"Shop API"}`, nil); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if err := run(papers); err != nil || !strings.Contains(out.String(), "FedRAMP class") || !strings.Contains(out.String(), "D") {
		t.Errorf("papers after the console changed them: %v\n%s", err, out.String())
	}

	// The record has both ways in it, and reads the same from either.
	if err := run(activity, "--last", "200"); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"changed the sign-in settings", "set a scan to repeat", "stopped a repeating scan", "changed the settings for auditor papers", "uploaded evaluations for auditor papers"} {
		if !strings.Contains(text, want) {
			t.Errorf("the record does not say %q:\n%s", want, text)
		}
	}
	if err := run(activity, "--format", "csv"); err != nil || !strings.HasPrefix(out.String(), "time,who,role,action") {
		t.Errorf("as CSV: %v %.60s", err, out.String())
	}
	if err := run(activity, "--format", "json"); err != nil {
		t.Fatal(err)
	}
	var events []access.Event
	if err := json.Unmarshal(out.Bytes(), &events); err != nil || len(events) < 5 {
		t.Errorf("as JSON: %v, %d events", err, len(events))
	}
	if err := run(papers, "evaluations", "--remove"); err != nil || !strings.Contains(out.String(), "none on file") {
		t.Errorf("removing evaluations: %v\n%s", err, out.String())
	}
}
