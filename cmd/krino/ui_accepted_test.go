package main

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	plain "github.com/radmike78/scanner/pkg/explain"
)

func soon(days int) string {
	return time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Format("2006-01-02")
}

func acceptBody(until string) string {
	return `{"vulnerability":"cve-2026-0001","where":"registry.example/shop/web:1.0","reason":"The vendor has no fix yet and the service is internal.","owner":"Payments team","until":"` + until + `"}`
}

func TestAcceptingARiskIsRecordedAndAppliesToTheNextScan(t *testing.T) {
	var mu sync.Mutex
	var asked [][]string
	u := startUI(t, t.TempDir(), func(_ context.Context, args []string, _ io.Writer, done func(*plain.Report) error) error {
		mu.Lock()
		asked = append(asked, args)
		mu.Unlock()
		return done(uiReport())
	})
	u.signIn()
	u.scan("registry.example/shop/web:1.0")
	// With no list of its own, the console says so: the scan must not go
	// looking for a list anywhere else.
	if i := slices.Index(asked[0], "--accepted"); i < 0 || asked[0][i+1] != "none" {
		t.Errorf("a scan with no accepted risks was not told to use none: %v", asked[0])
	}

	for what, body := range map[string]string{
		"no end":             `{"vulnerability":"CVE-2026-0001","reason":"The vendor has no fix yet and it is internal.","owner":"Payments team"}`,
		"an end in the past": acceptBody(soon(-1)),
		"an end too far off": acceptBody(soon(800)),
		"no reason":          `{"vulnerability":"CVE-2026-0001","owner":"Payments team","until":"` + soon(30) + `"}`,
		"no owner":           `{"vulnerability":"CVE-2026-0001","reason":"The vendor has no fix yet and it is internal.","until":"` + soon(30) + `"}`,
		"everything at once": `{"vulnerability":"*","reason":"The vendor has no fix yet and it is internal.","owner":"Payments team","until":"` + soon(30) + `"}`,
	} {
		if code, out := u.do("POST", "/api/accepted", body, nil); code != 400 {
			t.Errorf("%s: %d %s", what, code, out)
		}
	}
	code, body := u.do("POST", "/api/accepted", acceptBody(soon(30)), nil)
	if code != 200 {
		t.Fatalf("accepting: %d %s", code, body)
	}
	var made struct{ ID string }
	_ = json.Unmarshal([]byte(body), &made)

	_, list := u.do("GET", "/api/accepted", "", nil)
	for _, must := range []string{`"vulnerability":"CVE-2026-0001"`, `"where":"registry.example/shop/web"`, `"owner":"Payments team"`, `"ended":false`, `"accepted_by":"` + u.s.user + `"`} {
		if !strings.Contains(list, must) {
			t.Errorf("the list %s is missing %s", list, must)
		}
	}
	// The decision is on the record with its reason and its end.
	var noted bool
	for _, e := range u.activity() {
		if e.Action == "accepted a risk" && e.Target == "CVE-2026-0001" && strings.Contains(e.Detail, "Payments team") && strings.Contains(e.Detail, "The vendor has no fix yet") && strings.Contains(e.Detail, "until ") {
			noted = true
		}
	}
	if !noted {
		t.Errorf("accepting was not recorded with its reason: %+v", u.activity())
	}

	// The next scan is told. The one before it is as it was.
	u.scan("registry.example/shop/web:1.1")
	mu.Lock()
	last := asked[len(asked)-1]
	mu.Unlock()
	if i := slices.Index(last, "--accepted"); i < 0 || last[i+1] != filepath.Join(u.s.opt.dir, "accepted.json") {
		t.Errorf("the next scan was not told of the accepted risk: %v", last)
	}

	if code, _ := u.do("POST", "/api/accepted/"+made.ID+"/remove", `{}`, nil); code != 200 {
		t.Errorf("ending it: %d", code)
	}
	if code, _ := u.do("POST", "/api/accepted/"+made.ID+"/remove", `{}`, nil); code != 404 {
		t.Errorf("ending it twice: %d", code)
	}
	if !recorded(u.activity(), u.s.user, "ended the acceptance of a risk", "ok") {
		t.Error("ending it was not recorded")
	}
}

// Accepting a risk changes what every later report counts, so it is a
// permission of its own, and only an administrator has it to begin with.
func TestOnlySomeoneAllowedToMayAcceptARisk(t *testing.T) {
	u := startShared(t, nil)
	ada, sam, eve := u.as("ada", adaPass), u.as("sam", samPass), u.as("eve", evePass)
	for name, b := range map[string]*uiTest{"a user": sam, "an auditor": eve} {
		if code, _ := b.do("POST", "/api/accepted", acceptBody(soon(30)), nil); code != 403 {
			t.Errorf("%s accepted a risk: %d", name, code)
		}
		// They can read what has been accepted: the reports show it anyway.
		if code, _ := b.do("GET", "/api/accepted", "", nil); code != 200 {
			t.Errorf("%s could not read the accepted risks: %d", name, code)
		}
	}
	if !recorded(u.activity(), "sam", "tried to accept a risk", "refused") {
		t.Errorf("the refusal was not recorded: %+v", u.activity())
	}
	code, body := ada.do("POST", "/api/accepted", acceptBody(soon(30)), nil)
	if code != 200 {
		t.Fatalf("an administrator: %d %s", code, body)
	}
	var made struct{ ID string }
	_ = json.Unmarshal([]byte(body), &made)
	if code, _ := sam.do("POST", "/api/accepted/"+made.ID+"/remove", `{}`, nil); code != 403 {
		t.Errorf("a user ended an acceptance: %d", code)
	}
}
