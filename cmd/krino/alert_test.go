package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/access"
	"github.com/radmike78/scanner/pkg/notify"
)

// Where alerts go is set from a terminal as it is from the console, on
// the same list; and an assessment at a terminal tells those places.
func TestAlertsAreSetUpAndSentFromATerminal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".local", "state", "krino", "console")
	o, client := standIn(t)
	old := terminalSender
	terminalSender = func() *notify.Sender { return &notify.Sender{Client: client} }
	t.Cleanup(func() { terminalSender = old })

	var out bytes.Buffer
	run := func(stdin string, args ...string) error {
		out.Reset()
		return alertCmd(&out, strings.NewReader(stdin), args)
	}
	if err := run("", "list"); err != nil || !strings.Contains(out.String(), "nowhere yet") {
		t.Fatalf("an empty list: %v %q", err, out.String())
	}
	// A secret is never an argument, and has to be given.
	if err := run("", "add", "security", "--kind", "slack"); err == nil || !strings.Contains(err.Error(), "--secret-file") {
		t.Errorf("no secret: %v", err)
	}
	if err := run("not an address\n", "add", "security", "--kind", "slack", "--secret-stdin"); err == nil {
		t.Error("a webhook address that is not one was taken")
	}
	loose := filepath.Join(home, "loose")
	if err := os.WriteFile(loose, []byte("https://example.com/services/T0/B0/hidden-part\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run("", "add", "security", "--kind", "slack", "--secret-file", loose); err == nil || !strings.Contains(err.Error(), "only you can read") {
		t.Errorf("a secret file others can read: %v", err)
	}

	if err := run("https://example.com/services/T0/B0/hidden-part\n", "add", "security", "--kind", "slack", "--secret-stdin"); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(home, "token")
	if err := os.WriteFile(private, []byte("jira-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run("", "add", "tickets", "--kind", "jira", "--address", "https://example.com", "--project", "SEC", "--user", "bot@example.com", "--secret-file", private); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "secrets", "alert-security")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("where the address is kept: %v %v", st, err)
	}
	if err := run("", "list"); err != nil || !strings.Contains(out.String(), "security") || !strings.Contains(out.String(), "Jira") || strings.Contains(out.String(), "hidden-part") || strings.Contains(out.String(), "jira-token") {
		t.Errorf("list: %v\n%s", err, out.String())
	}

	// The console shows them, and can use them.
	u := startUI(t, dir, changing)
	u.signIn()
	if code, body := u.do("GET", "/api/alerts", "", nil); code != 200 || !strings.Contains(body, `"name":"security"`) || !strings.Contains(body, `"name":"tickets"`) {
		t.Errorf("the console does not show them: %d %s", code, body)
	}

	if err := run("", "test", "security"); err != nil || !strings.Contains(out.String(), "A message arrived") {
		t.Fatalf("test: %v %s", err, out.String())
	}
	if err := run("", "test", "nobody"); err == nil {
		t.Error("a place that is not there was tested")
	}
	paths, bodies := o.got()
	if len(paths) != 1 || paths[0] != "/services/T0/B0/hidden-part" || !strings.Contains(bodies[0], "this is a test") {
		t.Fatalf("the test message: %v %v", paths, bodies)
	}

	// After an assessment: one message, and a ticket for each thing to
	// fix now. A second assessment opens no second ticket.
	more.Store(false)
	rep := uiReport()
	var log bytes.Buffer
	if err := alertAfter(rep, rep.Scope, "image", &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "1 place told") {
		t.Errorf("what was said at the terminal: %s", log.String())
	}
	paths, bodies = o.got()
	tickets := 0
	for _, p := range paths[1:] {
		if p == "/rest/api/2/issue" {
			tickets++
		}
	}
	if tickets == 0 || len(paths) != 2+tickets || !strings.Contains(bodies[1], "needs someone now") && !strings.Contains(bodies[1], "need someone now") {
		t.Fatalf("after an assessment: %v\n%s", paths, bodies[1])
	}
	log.Reset()
	if err := alertAfter(rep, rep.Scope, "image", &log); err != nil {
		t.Fatal(err)
	}
	if again, _ := o.got(); len(again) != len(paths)+1 || !strings.Contains(log.String(), "0 tickets opened") {
		t.Errorf("a second assessment sent %d more, and said: %s", len(again)-len(paths), log.String())
	}

	// A place that refuses is reported, not passed over.
	o.fail.Store(true)
	if err := alertAfter(rep, rep.Scope, "image", &log); err == nil || !strings.Contains(err.Error(), "security") {
		t.Errorf("a refusal: %v", err)
	}
	o.fail.Store(false)

	events, err := (&access.Activity{Path: filepath.Join(dir, uiActivityFile)}).Recent(100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Action+" "+e.Outcome] = true
	}
	for _, want := range []string{"added a place for alerts ok", "tested a place for alerts ok", "sent an alert ok", "opened a ticket ok", "sent an alert failed"} {
		if !seen[want] {
			t.Errorf("the record has no %q: %v", want, seen)
		}
	}

	if err := run("", "remove", "security"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets", "alert-security")); !os.IsNotExist(err) {
		t.Errorf("the address was kept after the place was removed: %v", err)
	}
	if err := run("", "list"); err != nil || strings.Contains(out.String(), "security") || !strings.Contains(out.String(), "tickets") {
		t.Errorf("after removing one: %v\n%s", err, out.String())
	}
}
