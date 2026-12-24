package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// consoleWays gives, for everything the console's page can ask for, the
// command that does the same from a terminal. A route that is new and not
// listed here fails the test below: whoever adds something to the console
// says how it is done from the command line, and writes it in
// docs/console-and-command-line.md.
//
// An empty command is for what has no meaning at a terminal: signing in,
// and reading what the page itself needs to draw.
var consoleWays = map[string]string{
	"GET /sign-in": "", "GET /auth/options": "", "POST /auth/sign-in": "", "GET /auth/provider/{name}": "", "GET /auth/provider/{name}/return": "",
	"GET /auth/saml/{name}/metadata": "", "POST /auth/saml/{name}/acs": "", "GET /auth/saml/{name}/finish": "", "POST /auth/sign-out": "",
	"GET /{$}": "", "GET /api/state": "",
	"POST /auth/password": "krino ui user password NAME",

	"POST /api/scans":                     "krino assess IMAGE",
	"POST /api/scans/{id}/cancel":         "Ctrl-C",
	"GET /api/scans.csv":                  "krino ui scans --format csv",
	"GET /scan/{id}/{$}":                  "krino-report.html",
	"GET /scan/{id}/download/{file}":      "krino report --bundle FILE --format xlsx",
	"POST /scan/{id}/ask":                 "krino assess IMAGE --model NAME --chat",
	"POST /scan/{id}/fix":                 "krino fix IMAGE --step N",
	"GET /scan/{id}/fix/{rank}":           "krino fix IMAGE --step N",
	"GET /scan/{id}/fixes":                "krino fix IMAGE",
	"POST /api/scans/{id}/libraries":      "krino fix-libraries --bundle FILE --repository NAME",
	"GET /api/repeats":                    "krino ui repeat list",
	"POST /api/repeats":                   "krino ui repeat add IMAGE --every week",
	"POST /api/repeats/{id}/remove":       "krino ui repeat remove ID",
	"GET /api/accepted":                   "krino accept list",
	"POST /api/accepted":                  "krino accept add --vulnerability ID --reason WHY --owner WHO --until DATE",
	"POST /api/accepted/{id}/remove":      "krino accept remove ID",
	"GET /api/alerts":                     "krino alert add NAME --kind slack",
	"POST /api/alerts":                    "krino alert add NAME --kind slack",
	"POST /api/alerts/{name}/test":        "krino alert test NAME",
	"POST /api/alerts/{name}/remove":      "krino alert remove NAME",
	"GET /api/connections":                "krino integrate add KIND NAME",
	"POST /api/connections":               "krino integrate add KIND NAME",
	"POST /api/connections/{name}/check":  "krino integrate check NAME",
	"POST /api/connections/{name}/remove": "krino integrate remove NAME",
	"GET /api/people":                     "krino ui user add NAME --role ROLE",
	"POST /api/people":                    "krino ui user add NAME --role ROLE",
	"POST /api/people/{name}":             "krino ui user role NAME ROLE",
	"POST /api/people/{name}/remove":      "krino ui user remove NAME",
	"POST /api/roles":                     "krino ui role add NAME --allow PERMISSION",
	"POST /api/roles/{name}":              "krino ui role change NAME",
	"POST /api/roles/{name}/remove":       "krino ui role remove NAME",
	"GET /api/groups":                     "krino ui group add NAME --role ROLE",
	"POST /api/groups":                    "krino ui group add NAME --role ROLE",
	"POST /api/groups/sync":               "--sync-minutes",
	"POST /api/groups/{name}":             "krino ui group change NAME",
	"POST /api/groups/{name}/remove":      "krino ui group remove NAME",
	"GET /api/providers":                  "krino ui provider add NAME --type TYPE",
	"POST /api/providers":                 "krino ui provider add NAME --type TYPE",
	"POST /api/providers/{name}/check":    "krino ui provider check NAME",
	"POST /api/providers/{name}/remove":   "krino ui provider remove NAME",
	"GET /api/settings":                   "krino ui settings set --idle-minutes 30",
	"POST /api/settings":                  "krino ui settings set --idle-minutes 30",
	"GET /api/papers":                     "krino ui papers set --fedramp-class c --product NAME",
	"POST /api/papers":                    "krino ui papers set --fedramp-class c --product NAME",
	"POST /api/papers/evaluations":        "krino ui papers evaluations FILE",
	"POST /api/papers/aware":              "krino ui papers aware CVE-ID WHEN",
	"GET /api/activity":                   "krino ui activity",
	"GET /api/activity.csv":               "krino ui activity --format csv",
}

// Everything the console can do has a command, the guide names it, and
// the command exists.
func TestTheConsoleAndTheCommandLineStayInStep(t *testing.T) {
	raw, err := os.ReadFile("../../docs/console-and-command-line.md")
	if err != nil {
		t.Fatal(err)
	}
	guide := string(raw)
	u := startUI(t, t.TempDir(), instant)
	seen := map[string]bool{}
	for _, r := range u.s.routes() {
		seen[r.pattern] = true
		way, ok := consoleWays[r.pattern]
		if !ok {
			t.Errorf("the console answers %q and nothing says how that is done from the command line: add it to consoleWays and to docs/console-and-command-line.md", r.pattern)
			continue
		}
		if way != "" && !strings.Contains(guide, way) {
			t.Errorf("the guide does not give %q, the command for %s", way, r.pattern)
		}
	}
	for pattern := range consoleWays {
		if !seen[pattern] {
			t.Errorf("consoleWays lists %q, which the console no longer answers", pattern)
		}
	}

	// Every command the guide names exists.
	named := map[string]bool{}
	for _, m := range regexp.MustCompile("`krino ([a-z-]+)(?: ([a-z]+))?").FindAllStringSubmatch(guide, -1) {
		named[strings.TrimSpace(m[1]+" "+m[2])] = true
	}
	if len(named) < 20 {
		t.Fatalf("the guide names only %d commands", len(named))
	}
	for name := range named {
		words := strings.Fields(name)
		if words[0] != "ui" {
			// The second word of other commands is an argument or a verb
			// of their own.
			words = words[:1]
		}
		if len(words) == 2 && words[1] == "user" || len(words) == 1 && words[0] == "ui" {
			continue // started without a verb, these open the console or need a name
		}
		err := run(append(words, "--help"))
		if err != nil && (strings.Contains(err.Error(), "unknown subcommand") || strings.Contains(err.Error(), "usage: krino ui [--addr")) {
			t.Errorf("the guide names krino %s, which is not a command: %v", strings.Join(words, " "), err)
		}
	}
}
