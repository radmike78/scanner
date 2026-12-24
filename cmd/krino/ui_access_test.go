package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/access"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/integrate"
)

const (
	adaPass = "ada has a long password"
	samPass = "sam has a long password"
	evePass = "eve has a long password"
)

// startShared serves a console three people can sign in to: ada, an
// administrator; sam, a user; and eve, an auditor.
func startShared(t *testing.T, setup func(*access.Store)) *uiTest {
	t.Helper()
	dir := t.TempDir()
	st := &access.Store{Path: filepath.Join(dir, uiAccessFile)}
	// Stretching a password is slow on purpose, so the three accounts
	// are made once and their file copied for each test.
	if err := os.WriteFile(st.Path, threeAccounts(), 0o600); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(st)
	}
	u := startUI(t, dir, instant)
	if !u.s.shared {
		t.Fatal("a console with accounts did not ask people to sign in")
	}
	return u
}

var threeAccounts = sync.OnceValue(func() []byte {
	dir, err := os.MkdirTemp("", "krino-accounts")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	st := &access.Store{Path: filepath.Join(dir, uiAccessFile)}
	for _, a := range []struct {
		name string
		role access.Role
		pass string
	}{{"ada", access.Admin, adaPass}, {"sam", access.User, samPass}, {"eve", access.Auditor, evePass}} {
		if err := st.Add(a.name, a.role, a.pass, false); err != nil {
			panic(err)
		}
	}
	raw, err := os.ReadFile(st.Path)
	if err != nil {
		panic(err)
	}
	return raw
})

// as is the same console in another browser, signed in as someone.
func (u *uiTest) as(name, password string) *uiTest {
	u.t.Helper()
	other := u.browser()
	body, _ := json.Marshal(map[string]string{"name": name, "password": password})
	if code, out := other.do("POST", "/auth/sign-in", string(body), nil); code != 200 {
		u.t.Fatalf("%s could not sign in: %d %s", name, code, out)
	}
	return other
}

// browser is the same console in a browser nobody has signed in with.
func (u *uiTest) browser() *uiTest {
	jar, _ := cookiejar.New(nil)
	other := *u
	other.c = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &other
}

func (u *uiTest) scan(target string) string {
	u.t.Helper()
	code, body := u.do("POST", "/api/scans", `{"kind":"image","target":"`+target+`"}`, nil)
	var started struct{ ID string }
	_ = json.Unmarshal([]byte(body), &started)
	if code != 202 || started.ID == "" {
		u.t.Fatalf("starting a scan: %d %s", code, body)
	}
	u.wait(started.ID, "done")
	return started.ID
}

func (u *uiTest) activity() []access.Event {
	u.t.Helper()
	events, err := u.s.activity.Recent(1000)
	if err != nil {
		u.t.Fatal(err)
	}
	return events
}

func recorded(events []access.Event, who, action, outcome string) bool {
	for _, e := range events {
		if e.Who == who && strings.Contains(e.Action, action) && e.Outcome == outcome {
			return true
		}
	}
	return false
}

// Every address is either answered before sign-in on purpose, or open to
// anyone signed in on purpose, or needs a named permission. Nothing is
// left unguarded by being forgotten.
func TestEveryAddressSaysWhoMayUseIt(t *testing.T) {
	u := startShared(t, nil)
	open := map[string]bool{"GET /sign-in": true, "GET /auth/options": true, "POST /auth/sign-in": true, "GET /auth/provider/{name}": true, "GET /auth/provider/{name}/return": true,
		"GET /auth/saml/{name}/metadata": true, "POST /auth/saml/{name}/acs": true, "GET /auth/saml/{name}/finish": true}
	anyone := map[string]bool{"POST /auth/sign-out": true, "POST /auth/password": true, "GET /{$}": true, "GET /api/state": true}
	for _, rt := range u.s.routes() {
		switch {
		case rt.open != open[rt.pattern]:
			t.Errorf("%s: answered before sign-in = %v", rt.pattern, rt.open)
		case !rt.open && (rt.needs == "" && len(rt.either) == 0) != anyone[rt.pattern]:
			t.Errorf("%s: needs %q or one of %v", rt.pattern, rt.needs, rt.either)
		case rt.needs != "" && len(rt.either) > 0:
			t.Errorf("%s names its permission two ways", rt.pattern)
		case rt.early && !anyone[rt.pattern]:
			t.Errorf("%s is answered for someone who has not chosen a password yet", rt.pattern)
		}
		if strings.HasPrefix(rt.pattern, "POST ") && !rt.open && !rt.early && (rt.needs == access.ReadReports || rt.needs == access.DownloadReports || rt.needs == access.ReadActivity) {
			t.Errorf("%s changes something but needs only permission to read", rt.pattern)
		}
	}
}

// The three roles, asked for the same things: an administrator may do all
// of them, a user may scan and read, an auditor may read.
func TestEachRoleCanDoOnlyWhatItIsFor(t *testing.T) {
	u := startShared(t, nil)
	ada, sam, eve := u.as("ada", adaPass), u.as("sam", samPass), u.as("eve", evePass)
	id := ada.scan("registry.example/shop/web:1.0")

	type try struct {
		what, method, path, body string
		ada, sam, eve            bool
	}
	scanPath := "/scan/" + id
	for _, c := range []try{
		{"start a scan", "POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/api:2"}`, true, true, false},
		{"open a report", "GET", scanPath + "/", "", true, true, true},
		{"download a report", "GET", scanPath + "/download/report.html", "", true, true, true},
		{"download the list of scans", "GET", "/api/scans.csv", "", true, true, true},
		{"see how a fix went", "GET", scanPath + "/fixes", "", true, true, true},
		{"carry out a fix", "POST", scanPath + "/fix", `{"rank":1}`, true, false, false},
		{"set a scan to repeat", "POST", "/api/repeats", `{"kind":"image","target":"registry.example/shop/again:1","every":"week"}`, true, true, false},
		{"list repeating scans", "GET", "/api/repeats", "", true, true, false},
		{"read the accepted risks", "GET", "/api/accepted", "", true, true, true},
		{"accept a risk", "POST", "/api/accepted", `{"vulnerability":"CVE-2026-0001","reason":"The vendor has no fix yet and the service is internal.","owner":"Payments team","until":"` + time.Now().UTC().Add(30*24*time.Hour).Format("2006-01-02") + `"}`, true, false, false},
		{"end an acceptance", "POST", "/api/accepted/0123456789abcdef/remove", `{}`, true, false, false},
		{"list the places alerts go", "GET", "/api/alerts", "", true, false, false},
		{"add a place for alerts", "POST", "/api/alerts", `{"name":"chat","kind":"slack","secret":"https://chat.example/hook","on_urgent":true}`, true, false, false},
		{"remove a place for alerts", "POST", "/api/alerts/chat/remove", `{}`, true, false, false},
		{"list connections", "GET", "/api/connections", "", true, false, false},
		{"connect a registry", "POST", "/api/connections", `{"kind":"registry","name":"quay","endpoint":"quay.example.com","settings":{"anonymous":"true"}}`, true, false, false},
		{"check a connection", "POST", "/api/connections/quay/check", `{}`, true, false, false},
		{"remove a connection", "POST", "/api/connections/quay/remove", `{}`, true, false, false},
		{"list people", "GET", "/api/people", "", true, false, false},
		{"add a person", "POST", "/api/people", `{"name":"tom","role":"user"}`, true, false, false},
		{"change a role", "POST", "/api/people/tom", `{"role":"auditor"}`, true, false, false},
		{"remove a person", "POST", "/api/people/tom/remove", `{}`, true, false, false},
		{"list groups", "GET", "/api/groups", "", true, false, false},
		{"make a group", "POST", "/api/groups", `{"name":"readers","label":"Readers","roles":["auditor"]}`, true, false, false},
		{"change a group", "POST", "/api/groups/readers", `{"label":"Readers","roles":["auditor"],"members":["tom"]}`, true, false, false},
		{"check directory groups", "POST", "/api/groups/sync", `{}`, true, false, false},
		{"remove a group", "POST", "/api/groups/readers/remove", `{}`, true, false, false},
		{"list identity providers", "GET", "/api/providers", "", true, false, false},
		{"add an identity provider", "POST", "/api/providers", `{"name":"okta","type":"okta","fields":{"okta_domain":"example.okta.com","client_id":"krino"}}`, true, false, false},
		{"check an identity provider", "POST", "/api/providers/okta/check", `{}`, true, false, false},
		{"remove an identity provider", "POST", "/api/providers/okta/remove", `{}`, true, false, false},
		{"read the settings", "GET", "/api/settings", "", true, false, false},
		{"change the settings", "POST", "/api/settings", `{"wrong_tries":6}`, true, false, false},
		{"read the activity record", "GET", "/api/activity", "", true, false, true},
		{"download the activity record", "GET", "/api/activity.csv", "", true, false, true},
	} {
		// Those who may not go first, so that what they are refused is
		// not something an administrator had already removed.
		for _, who := range []struct {
			name string
			b    *uiTest
			may  bool
		}{{"an auditor", eve, c.eve}, {"a user", sam, c.sam}, {"an administrator", ada, c.ada}} {
			code, body := who.b.do(c.method, c.path, c.body, nil)
			if who.may && (code == 401 || code == 403) {
				t.Errorf("%s could not %s: %d %s", who.name, c.what, code, body)
			}
			if !who.may && code != 403 {
				t.Errorf("%s was not refused when trying to %s: %d %s", who.name, c.what, code, body)
			}
		}
	}

	// The report offers the button only to someone who may press it.
	for name, b := range map[string]*uiTest{"ada": ada, "sam": sam, "eve": eve} {
		_, page := b.do("GET", scanPath+"/", "", nil)
		if has := strings.Contains(page, `data-fixstart="1"`); has != (name == "ada") {
			t.Errorf("%s: the button that runs a fix is shown = %v", name, has)
		}
		if says := strings.Contains(page, "Running a fix needs an administrator"); says == (name == "ada") {
			t.Errorf("%s: told that a fix needs an administrator = %v", name, says)
		}
	}
	// What each may do is what the page is told, so it can hide the rest.
	for name, want := range map[string]string{"ada": "scan,scan_connected,cancel_scans,ask_model,fix,accept_risks,connect,manage_people,manage_roles,manage_settings,read_activity,read_reports,download_reports", "sam": "scan,scan_connected,ask_model,read_reports,download_reports", "eve": "read_activity,read_reports,download_reports"} {
		b := map[string]*uiTest{"ada": ada, "sam": sam, "eve": eve}[name]
		_, body := b.do("GET", "/api/state", "", nil)
		var st struct {
			Me  uiMe
			Dir string
		}
		_ = json.Unmarshal([]byte(body), &st)
		for p, can := range st.Me.Can {
			if can != strings.Contains(","+want+",", ","+p+",") {
				t.Errorf("%s is told %s = %v", name, p, can)
			}
		}
		if (st.Dir != "") != (name == "ada") {
			t.Errorf("%s is told where the server keeps its files: %q", name, st.Dir)
		}
	}

	// Who did what is on record, and so is what was refused.
	events := u.activity()
	for _, want := range [][3]string{{"ada", "signed in", "ok"}, {"sam", "started a scan", "ok"}, {"ada", "started a fix", "ok"},
		{"sam", "tried to carry out a fix", "refused"}, {"eve", "tried to start or cancel a scan", "refused"}, {"sam", "tried to see or change who can sign in", "refused"},
		{"ada", "added a person", "ok"}, {"ada", "connected", "ok"}, {"eve", "opened a report", "ok"}, {"eve", "downloaded a report", "ok"}} {
		if !recorded(events, want[0], want[1], want[2]) {
			t.Errorf("not on record: %v", want)
		}
	}
	raw, _ := os.ReadFile(u.s.activity.Path)
	for _, secret := range []string{adaPass, samPass, evePass} {
		if strings.Contains(string(raw), secret) {
			t.Error("a password is in the activity record")
		}
	}
}

func TestNobodyGetsInWithoutSigningIn(t *testing.T) {
	u := startShared(t, nil)
	out := u.browser()
	// A page sends the browser to sign in; a request for data is refused.
	if code, _ := out.do("GET", "/", "", nil); code != http.StatusSeeOther {
		t.Errorf("the home page without signing in: %d", code)
	}
	for _, path := range []string{"/api/state", "/api/people", "/api/activity", "/api/connections", "/api/scans.csv"} {
		if code, body := out.do("GET", path, "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") }); code != 401 || !strings.Contains(body, "sign_in") {
			t.Errorf("%s without signing in: %d %s", path, code, body)
		}
	}
	if code, _ := out.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 401 {
		t.Errorf("starting a scan without signing in: %d", code)
	}
	// The key that opens a console started for one person opens nothing here.
	if code, _ := out.do("GET", "/?t="+u.s.token, "", nil); code != http.StatusSeeOther {
		t.Errorf("the printed key was honoured: %d", code)
	}
	out.do("GET", "/", "", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: uiCookie, Value: u.s.token}) })
	if code, _ := out.do("GET", "/api/state", "", func(r *http.Request) {
		r.Header.Set("X-Krino-Console", "1")
		r.AddCookie(&http.Cookie{Name: uiCookie, Value: u.s.token})
		r.AddCookie(&http.Cookie{Name: "krino_session", Value: strings.Repeat("a", 64)})
	}); code != 401 {
		t.Errorf("a made-up session was honoured: %d", code)
	}
	// The sign-in page itself is there for anyone, and gives nothing away.
	code, page := out.do("GET", "/sign-in", "", nil)
	if code != 200 || !strings.Contains(page, "Sign in") || strings.Contains(page, "ada") {
		t.Errorf("sign-in page: %d", code)
	}

	// A sign-in from another site's page is not accepted.
	if code, _ := out.do("POST", "/auth/sign-in", `{"name":"ada","password":"`+adaPass+`"}`, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); code != 403 {
		t.Errorf("a sign-in posted from another site: %d", code)
	}
	// A wrong password and an unknown name get the same answer.
	_, a := out.do("POST", "/auth/sign-in", `{"name":"ada","password":"not the password"}`, nil)
	_, b := out.do("POST", "/auth/sign-in", `{"name":"nobody","password":"not the password"}`, nil)
	if a != b || !strings.Contains(a, "do not match") {
		t.Errorf("a wrong password and an unknown name are told apart:\n%s\n%s", a, b)
	}
	// After five wrong passwords the name is locked for a while, even
	// for the right one.
	for range 4 {
		out.do("POST", "/auth/sign-in", `{"name":"ada","password":"not the password"}`, nil)
	}
	code, body := out.do("POST", "/auth/sign-in", `{"name":"ada","password":"`+adaPass+`"}`, nil)
	if code != http.StatusTooManyRequests || !strings.Contains(body, "Try again in") {
		t.Errorf("after five wrong passwords: %d %s", code, body)
	}
	if !recorded(u.activity(), "ada", "tried to sign in", "refused") {
		t.Error("wrong passwords are not on record")
	}

	// Signing out ends the session, not just the cookie.
	sam := u.as("sam", samPass)
	var kept *http.Cookie
	base, _ := url.Parse(u.base)
	for _, c := range sam.c.Jar.Cookies(base) {
		if c.Name == "krino_session" {
			kept = c
		}
	}
	if kept == nil {
		t.Fatal("no session cookie")
	}
	if code, _ := sam.do("POST", "/auth/sign-out", `{}`, nil); code != 200 {
		t.Fatalf("signing out: %d", code)
	}
	if code, _ := out.do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1"); r.AddCookie(kept) }); code != 401 {
		t.Errorf("a signed-out session still works: %d", code)
	}
}

func TestAPasswordSomeoneElseChoseIsReplacedFirst(t *testing.T) {
	u := startShared(t, nil)
	ada := u.as("ada", adaPass)
	code, body := ada.do("POST", "/api/people", `{"name":"Tom","role":"user"}`, nil)
	var made struct{ Name, Password string }
	_ = json.Unmarshal([]byte(body), &made)
	if code != 200 || made.Name != "tom" || len(made.Password) < 20 {
		t.Fatalf("adding a person: %d %s", code, body)
	}
	raw, _ := os.ReadFile(u.s.acc.Path)
	if strings.Contains(string(raw), made.Password) || strings.Contains(string(raw), adaPass) {
		t.Error("a password is stored as it was typed")
	}
	if strings.Contains(string(raw)+u.log.String(), made.Password) {
		t.Error("the made-up password was written somewhere")
	}

	tom := u.browser()
	code, body = tom.do("POST", "/auth/sign-in", `{"name":"tom","password":"`+made.Password+`"}`, nil)
	if code != 200 || !strings.Contains(body, `"must_change":true`) {
		t.Fatalf("first sign-in: %d %s", code, body)
	}
	// Until it is replaced, nothing else is open.
	if code, _ := tom.do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") }); code != 403 {
		t.Errorf("state before choosing a password: %d", code)
	}
	if code, _ := tom.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 403 {
		t.Errorf("a scan before choosing a password: %d", code)
	}
	if code, _ := tom.do("GET", "/", "", nil); code != http.StatusSeeOther {
		t.Errorf("the home page before choosing a password: %d", code)
	}
	for _, bad := range []string{`{"current":"wrong","new":"tom chose this one"}`, `{"current":"` + made.Password + `","new":"short"}`, `{"current":"` + made.Password + `","new":"` + made.Password + `"}`} {
		if code, _ := tom.do("POST", "/auth/password", bad, nil); code < 400 {
			t.Errorf("%s was accepted", bad)
		}
	}
	if code, body := tom.do("POST", "/auth/password", `{"current":"`+made.Password+`","new":"tom chose this one"}`, nil); code != 200 {
		t.Fatalf("choosing a password: %d %s", code, body)
	}
	if code, _ := tom.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 202 {
		t.Errorf("a scan after choosing a password: %d", code)
	}
	if code, _ := u.browser().do("POST", "/auth/sign-in", `{"name":"tom","password":"`+made.Password+`"}`, nil); code != 401 {
		t.Errorf("the made-up password still works: %d", code)
	}
}

func TestAChangeToAPersonAppliesAtOnce(t *testing.T) {
	u := startShared(t, nil)
	ada, sam := u.as("ada", adaPass), u.as("sam", samPass)
	state := func(b *uiTest) (int, string) {
		code, body := b.do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") })
		var st struct{ Me uiMe }
		_ = json.Unmarshal([]byte(body), &st)
		return code, st.Me.Label
	}
	// Changed from the command line while the console runs: the very
	// next thing sam does is done under the new role.
	if err := (&access.Store{Path: u.s.acc.Path}).SetRole("sam", access.Auditor); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if code, role := state(sam); code != 200 || role != "Auditor" {
		t.Errorf("after a change of role from the command line: %d %s", code, role)
	}
	if code, _ := sam.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 403 {
		t.Errorf("sam, now an auditor, started a scan: %d", code)
	}
	// Changed in the People page: the same, with no need to sign in again.
	if code, body := ada.do("POST", "/api/people/sam", `{"role":"user"}`, nil); code != 200 {
		t.Fatalf("changing a role: %d %s", code, body)
	}
	if code, role := state(sam); code != 200 || role != "User" {
		t.Errorf("after a change of role on the People page: %d %s", code, role)
	}
	if code, _ := sam.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 202 {
		t.Errorf("sam, a user again, could not start a scan: %d", code)
	}
	if code, body := ada.do("POST", "/api/people/sam", `{"disabled":true}`, nil); code != 200 {
		t.Fatalf("stopping a person: %d %s", code, body)
	}
	if code, _ := state(sam); code != 401 {
		t.Errorf("sam's session outlived being stopped: %d", code)
	}
	if code, _ := u.browser().do("POST", "/auth/sign-in", `{"name":"sam","password":"`+samPass+`"}`, nil); code != 401 {
		t.Errorf("a stopped person signed in: %d", code)
	}
	// A new password signs the person out everywhere and is shown once.
	eve := u.as("eve", evePass)
	code, body := ada.do("POST", "/api/people/eve", `{"reset":true}`, nil)
	if code != 200 || !strings.Contains(body, `"password"`) {
		t.Fatalf("a new password: %d %s", code, body)
	}
	if code, _ := state(eve); code != 401 {
		t.Errorf("eve's session outlived a new password: %d", code)
	}
	// An administrator does not lock themselves out, and the last one stays.
	for what, req := range map[string][2]string{"demote themselves": {"/api/people/ada", `{"role":"user"}`}, "stop themselves": {"/api/people/ada", `{"disabled":true}`}, "remove themselves": {"/api/people/ada/remove", `{}`}} {
		if code, _ := ada.do("POST", req[0], req[1], nil); code != http.StatusConflict {
			t.Errorf("an administrator could %s: %d", what, code)
		}
	}
	if code, role := state(ada); code != 200 || role != "Administrator" {
		t.Errorf("ada afterwards: %d %s", code, role)
	}
}

// A connection typed into the page is kept where only the account Krino
// runs as can read it, and the page cannot be used to reach other files.
func TestAnAdministratorConnectsARegistryWithoutNamingFilesOnTheServer(t *testing.T) {
	u := startShared(t, nil)
	ada := u.as("ada", adaPass)
	st := integrate.Store{Path: u.s.opt.file}

	code, body := ada.do("POST", "/api/connections", `{"kind":"registry","name":"harbor","endpoint":"harbor.example.com","settings":{"username":"robot$krino"},"secrets":{"password":"hunter2-registry-secret"}}`, nil)
	if code != 200 {
		t.Fatalf("connecting: %d %s", code, body)
	}
	in, err := st.Get("harbor")
	if err != nil || in.Setting("username") != "robot$krino" || !strings.HasPrefix(in.Secrets["password"], "file:") {
		t.Fatalf("%+v %v", in, err)
	}
	kept := strings.TrimPrefix(in.Secrets["password"], "file:")
	if info, err := os.Stat(kept); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the credential file: %v %v", info, err)
	}
	if raw, _ := os.ReadFile(kept); string(raw) != "hunter2-registry-secret" {
		t.Errorf("the credential was not kept as typed: %q", raw)
	}
	_, list := ada.do("GET", "/api/connections", "", nil)
	rawStore, _ := os.ReadFile(st.Path)
	rawLog, _ := os.ReadFile(u.s.activity.Path)
	if strings.Contains(list+string(rawStore)+string(rawLog), "hunter2") || strings.Contains(list, kept) {
		t.Error("the credential, or where it is kept, is shown or recorded")
	}
	if !strings.Contains(list, `"harbor"`) || !strings.Contains(list, `"password"`) {
		t.Errorf("the connection is not listed with what it holds: %s", list)
	}

	// Two credentials for one connection are both kept.
	code, body = ada.do("POST", "/api/connections", `{"kind":"eks","name":"prod","settings":{"region":"eu-west-1","cluster":"prod"},"secrets":{"access_key_id":"AKIDEXAMPLE","secret_access_key":"wJalrEXAMPLE"}}`, nil)
	if code != 200 {
		t.Fatalf("connecting with two credentials: %d %s", code, body)
	}
	eks, _ := st.Get("prod")
	for role, want := range map[string]string{"access_key_id": "AKIDEXAMPLE", "secret_access_key": "wJalrEXAMPLE"} {
		if raw, err := os.ReadFile(strings.TrimPrefix(eks.Secrets[role], "file:")); err != nil || string(raw) != want {
			t.Errorf("%s: %q %v", role, raw, err)
		}
	}

	for what, req := range map[string]string{
		"a file on the server as kubeconfig": `{"kind":"kubernetes","name":"k1","settings":{"kubeconfig":"/etc/shadow"}}`,
		"a helper program":                   `{"kind":"kubernetes","name":"k2","endpoint":"https://api.example:6443","settings":{"allow_exec":"true"},"secrets":{"token":"t"}}`,
		"a CA named by path":                 `{"kind":"kubernetes","name":"k3","endpoint":"https://api.example:6443","settings":{"ca_file":"/etc/passwd"},"secrets":{"token":"t"}}`,
		"a credential named by reference":    `{"kind":"registry","name":"k4","endpoint":"r.example.com","secrets":{"password":""},"settings":{"password":"file:/etc/shadow"}}`,
		"an unknown setting":                 `{"kind":"registry","name":"k5","endpoint":"r.example.com","settings":{"anonymous":"true","nonsense":"1"}}`,
		"something that is not a CA":         `{"kind":"kubernetes","name":"k6","endpoint":"https://api.example:6443","secrets":{"token":"t"},"ca":"hello"}`,
		"a private key as a CA":              `{"kind":"kubernetes","name":"k7","endpoint":"https://api.example:6443","secrets":{"token":"t"},"ca":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"}`,
		"a model":                            `{"kind":"model","name":"k8","endpoint":"http://localhost:11434/v1"}`,
		"a name that is a path":              `{"kind":"registry","name":"../k9","endpoint":"r.example.com","settings":{"anonymous":"true"}}`,
		"a name already taken":               `{"kind":"registry","name":"harbor","endpoint":"other.example.com","settings":{"anonymous":"true"}}`,
		"nothing it needs":                   `{"kind":"registry","name":"k10"}`,
	} {
		if code, body := ada.do("POST", "/api/connections", req, nil); code != 400 {
			t.Errorf("%s was accepted: %d %s", what, code, body)
		}
	}
	all, _ := st.List()
	if len(all) != 2 {
		t.Errorf("a refused connection was left behind: %d connections", len(all))
	}
	if again, _ := st.Get("harbor"); again.Endpoint != "harbor.example.com" {
		t.Error("an existing connection was replaced")
	}

	// A user can scan what an administrator connected, and no more.
	sam := u.as("sam", samPass)
	_, body = sam.do("GET", "/api/state", "", nil)
	if !strings.Contains(body, `"harbor"`) || strings.Contains(body, "harbor.example.com") {
		t.Errorf("a user sees connections by name only: %s", body)
	}
	if code, _ := ada.do("POST", "/api/connections/harbor/remove", `{}`, nil); code != 200 {
		t.Errorf("removing: %d", code)
	}
	if _, err := st.Get("harbor"); err == nil {
		t.Error("a removed connection is still there")
	}
}

// Other machines are served only with everything that makes it safe.
func TestOtherMachinesAreServedOnlyOverHTTPSToPeopleWhoSignIn(t *testing.T) {
	dir := t.TempDir()
	pub, _ := url.Parse("https://krino.example.com")
	if ln, err := uiListen("0.0.0.0:0", uiOptions{dir: dir, public: pub, cert: "c", key: "k"}); err == nil {
		ln.Close()
		t.Error("served to other machines with no accounts")
	}
	if err := (&access.Store{Path: filepath.Join(dir, uiAccessFile)}).Add("ada", access.Admin, adaPass, false); err != nil {
		t.Fatal(err)
	}
	for what, opt := range map[string]uiOptions{"no address people open": {dir: dir, cert: "c", key: "k"}, "no HTTPS": {dir: dir, public: pub}} {
		if ln, err := uiListen("0.0.0.0:0", opt); err == nil {
			ln.Close()
			t.Errorf("served to other machines with %s", what)
		}
	}
	for _, opt := range []uiOptions{{dir: dir, public: pub, cert: "c", key: "k"}, {dir: dir, public: pub, proxied: true}} {
		ln, err := uiListen("0.0.0.0:0", opt)
		if err != nil {
			t.Fatalf("%+v: %v", opt, err)
		}
		ln.Close()
	}

	// Behind a proxy, under its public name: only that name is answered,
	// cookies are for HTTPS only, and the proxy says where a request came from.
	ln, err := uiListen("127.0.0.1:0", uiOptions{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s, at, err := newUIServer(uiOptions{dir: dir, db: t.TempDir(), file: filepath.Join(t.TempDir(), "i.json"), public: pub, proxied: true}, ln, os.Stderr)
	if err != nil || at != "https://krino.example.com/" {
		t.Fatal(at, err)
	}
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	post := func(host, origin string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+"/auth/sign-in", strings.NewReader(`{"name":"ada","password":"`+adaPass+`"}`))
		req.Host = host
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Krino-Console", "1")
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := post(strings.TrimPrefix(srv.URL, "http://"), srv.URL); res.StatusCode != 403 {
		t.Errorf("answered under its own address behind the proxy: %d", res.StatusCode)
	}
	if res := post("krino.example.com", "https://evil.example"); res.StatusCode != 403 {
		t.Errorf("a sign-in from another site: %d", res.StatusCode)
	}
	res := post("krino.example.com", "https://krino.example.com")
	if res.StatusCode != 200 || len(res.Cookies()) != 1 {
		t.Fatalf("signing in under the public name: %d", res.StatusCode)
	}
	c := res.Cookies()[0]
	if c.Name != "__Host-krino_session" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Errorf("the session cookie: %+v", c)
	}
	if res.Header.Get("Strict-Transport-Security") == "" {
		t.Error("HTTPS is not insisted on")
	}
	events, _ := s.activity.Recent(5)
	if len(events) == 0 || events[0].From != "198.51.100.7" {
		t.Errorf("where the sign-in came from: %+v", events)
	}
}

// Signing in through the organisation's identity provider, end to end: the
// browser is sent there, comes back with a code, and is who the provider's
// signed statement says, with the role their group maps to.
func TestSigningInThroughTheIdentityProvider(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	person := map[string]any{"sub": "u-1", "preferred_username": "grace", "name": "Grace Hopper", "groups": []string{"security-audit"}}
	nonces := map[string]string{}
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	defer idp.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k", "n": b64(key.N.Bytes()), "e": "AQAB"}}})
	})
	// The provider's own sign-in page is skipped: it signs the person in
	// and sends the browser straight back, as a real one does afterwards.
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		nonces["the-code"] = q.Get("nonce")
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=the-code&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		now := time.Now().Unix()
		claims := map[string]any{"iss": idp.URL, "aud": "krino", "iat": now, "exp": now + 300, "nonce": nonces[r.PostForm.Get("code")]}
		for k, v := range person {
			claims[k] = v
		}
		head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k"})
		body, _ := json.Marshal(claims)
		msg := b64(head) + "." + b64(body)
		sum := sha256.Sum256([]byte(msg))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": msg + "." + b64(sig)})
	})

	u := startShared(t, func(st *access.Store) {
		if err := st.PutProvider(access.Provider{Name: "corp", Kind: access.KindOIDC, Label: "Example Corp", Issuer: idp.URL, ClientID: "krino", Groups: map[string]access.Role{"security-audit": access.Auditor, "platform": access.Admin}}); err != nil {
			t.Fatal(err)
		}
	})
	if _, body := u.browser().do("GET", "/auth/options", "", nil); !strings.Contains(body, `{"name":"corp","label":"Example Corp"}`) {
		t.Fatalf("the sign-in page is not offered the provider: %s", body)
	}

	// through follows the browser from Krino to the provider and back.
	through := func() (*uiTest, string) {
		b := u.browser()
		b.c.CheckRedirect = nil
		res, err := b.c.Get(u.base + "/auth/provider/corp")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return b, res.Request.URL.Path + "?" + res.Request.URL.RawQuery
	}
	grace, landed := through()
	if landed != "/?" {
		t.Fatalf("after signing in at the provider the browser is at %s", landed)
	}
	_, body := grace.do("GET", "/api/state", "", nil)
	var st struct{ Me uiMe }
	_ = json.Unmarshal([]byte(body), &st)
	if st.Me.Name != "grace" || st.Me.Display != "Grace Hopper" || st.Me.Label != "Auditor" || st.Me.Source != "provider" || st.Me.Can["scan"] || !st.Me.Can["read_activity"] {
		t.Errorf("who the console thinks signed in: %+v", st.Me)
	}
	if code, _ := grace.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 403 {
		t.Errorf("an auditor from the provider started a scan: %d", code)
	}
	// Their password is the provider's business.
	if code, _ := grace.do("POST", "/auth/password", `{"current":"x","new":"a new long password"}`, nil); code != http.StatusConflict {
		t.Errorf("changing a provider password in Krino: %d", code)
	}

	// Someone the provider vouches for, in no group Krino knows, is not let in.
	person["preferred_username"], person["groups"] = "mallory", []string{"sales"}
	nobody, landed := through()
	if landed != "/sign-in?why=norole" {
		t.Errorf("someone with no role landed at %s", landed)
	}
	if code, _ := nobody.do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") }); code != 401 {
		t.Errorf("someone with no role has a session: %d", code)
	}
	// A return nobody began, or began in another browser, signs nobody in.
	stray := u.browser()
	if code, _ := stray.do("GET", "/auth/provider/corp/return?code=the-code&state=made-up", "", nil); code != http.StatusSeeOther {
		t.Errorf("a return nobody began: %d", code)
	}
	if code, _ := stray.do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") }); code != 401 {
		t.Errorf("a return nobody began gave a session: %d", code)
	}
	events := u.activity()
	if !recorded(events, "grace", "signed in", "ok") || !recorded(events, "mallory", "tried to sign in", "refused") {
		t.Errorf("sign-ins through the provider are not on record: %+v", events)
	}
}

// A user stops their own scan. Somebody else's is an administrator's to stop.
func TestAUserCancelsOnlyTheirOwnScan(t *testing.T) {
	u := startShared(t, func(st *access.Store) {
		if err := st.Add("tom", access.User, "tom has a long password", false); err != nil {
			t.Fatal(err)
		}
	})
	release := make(chan struct{})
	u.s.run = func(ctx context.Context, _ []string, _ io.Writer, _ func(*plain.Report) error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return errors.New("released")
		}
	}
	defer close(release)
	sam, tom, ada := u.as("sam", samPass), u.as("tom", "tom has a long password"), u.as("ada", adaPass)
	start := func(b *uiTest, target string) string {
		_, body := b.do("POST", "/api/scans", `{"kind":"image","target":"`+target+`"}`, nil)
		var started struct{ ID string }
		_ = json.Unmarshal([]byte(body), &started)
		return started.ID
	}
	first, second := start(sam, "registry.example/a:1"), start(sam, "registry.example/b:1")
	sam.wait(first, "running")
	if code, _ := tom.do("POST", "/api/scans/"+first+"/cancel", `{}`, nil); code != 403 {
		t.Errorf("a user cancelled somebody else's scan: %d", code)
	}
	if code, _ := sam.do("POST", "/api/scans/"+first+"/cancel", `{}`, nil); code != 200 {
		t.Errorf("a user could not cancel their own scan: %d", code)
	}
	sam.wait(first, "failed")
	if code, _ := ada.do("POST", "/api/scans/"+second+"/cancel", `{}`, nil); code != 200 {
		t.Errorf("an administrator could not cancel a scan: %d", code)
	}
	sc := sam.wait(second, "failed")
	if sc.By != "sam" {
		t.Errorf("who asked for the scan: %q", sc.By)
	}
}

// An administrator makes a role of exactly the permissions wanted, gives
// one person a little more than their role, and both apply at once.
func TestAnAdministratorGivesOutExactlyThePermissionsWanted(t *testing.T) {
	u := startShared(t, nil)
	ada, sam, eve := u.as("ada", adaPass), u.as("sam", samPass), u.as("eve", evePass)
	id := ada.scan("registry.example/shop/web:1.0")
	fix := func(b *uiTest) int {
		code, _ := b.do("POST", "/scan/"+id+"/fix", `{"rank":1}`, nil)
		return code
	}
	can := func(b *uiTest) (map[string]bool, string) {
		_, body := b.do("GET", "/api/state", "", nil)
		var st struct{ Me uiMe }
		_ = json.Unmarshal([]byte(body), &st)
		return st.Me.Can, st.Me.Label
	}

	// A role that reads, scans and fixes, and nothing else.
	if code, body := ada.do("POST", "/api/roles", `{"name":"remediator","label":"Remediator","summary":"Fixes what scans find.","can":["read_reports","scan","fix"]}`, nil); code != 200 {
		t.Fatalf("making a role: %d %s", code, body)
	}
	for what, req := range map[string]string{
		"a role with a built-in name": `{"name":"admin","label":"x","can":["fix"]}`,
		"a role that allows nothing":  `{"name":"nothing","label":"x","can":[]}`,
		"a made-up permission":        `{"name":"odd","label":"x","can":["sudo"]}`,
	} {
		if code, _ := ada.do("POST", "/api/roles", req, nil); code != 400 {
			t.Errorf("%s: %d", what, code)
		}
	}
	if fix(sam) != 403 {
		t.Fatal("a user could fix before being allowed to")
	}
	if code, body := ada.do("POST", "/api/people/sam", `{"role":"remediator"}`, nil); code != 200 {
		t.Fatalf("giving the role: %d %s", code, body)
	}
	// It applies to the session sam already has.
	got, label := can(sam)
	if label != "Remediator" || !got["fix"] || !got["scan"] || got["connect"] || got["manage_people"] || got["download_reports"] || got["scan_connected"] {
		t.Errorf("sam as a remediator: %s %v", label, got)
	}
	if code := fix(sam); code != 202 {
		t.Errorf("a remediator could not fix: %d", code)
	}
	if code, _ := sam.do("GET", "/api/connections", "", nil); code != 403 {
		t.Errorf("a remediator saw connections: %d", code)
	}
	if code, _ := sam.do("GET", "/scan/"+id+"/download/report.html", "", nil); code != 403 {
		t.Errorf("a remediator downloaded a report without being allowed to: %d", code)
	}
	// Scanning one image and scanning a whole registry are separate.
	if code, _ := sam.do("POST", "/api/scans", `{"kind":"registry","target":"anything"}`, nil); code != 403 {
		t.Errorf("a remediator scanned a registry: %d", code)
	}
	// Taking a permission out of the role takes it from everyone who has it.
	if code, body := ada.do("POST", "/api/roles/remediator", `{"label":"Remediator","can":["read_reports","scan"]}`, nil); code != 200 {
		t.Fatalf("changing a role: %d %s", code, body)
	}
	if code := fix(sam); code != 403 {
		t.Errorf("a permission taken out of a role still worked: %d", code)
	}
	// A role somebody has is not removed from under them.
	if code, _ := ada.do("POST", "/api/roles/remediator/remove", `{}`, nil); code != 400 {
		t.Errorf("a role in use was removed: %d", code)
	}

	// One person, a little more than their role: an auditor who may also fix.
	if fix(eve) != 403 {
		t.Fatal("an auditor could fix before being allowed to")
	}
	if code, body := ada.do("POST", "/api/people/eve", `{"also_allowed":["fix"]}`, nil); code != 200 {
		t.Fatalf("giving one person more: %d %s", code, body)
	}
	got, label = can(eve)
	if label != "Auditor, plus 1 more permission" || !got["fix"] || got["scan"] || !got["read_activity"] {
		t.Errorf("eve, given more: %s %v", label, got)
	}
	_, page := eve.do("GET", "/scan/"+id+"/", "", nil)
	if !strings.Contains(page, `data-fixstart="1"`) {
		t.Error("someone allowed to fix is not offered the button")
	}
	if code, _ := ada.do("POST", "/api/people/eve", `{"also_allowed":[]}`, nil); code != 200 || fix(eve) != 403 {
		t.Error("taking the extra permission back did not apply")
	}
	if code, _ := ada.do("POST", "/api/people/eve", `{"also_allowed":["sudo"]}`, nil); code != 400 {
		t.Errorf("a made-up permission was given to a person: %d", code)
	}
	_, body := ada.do("GET", "/api/people", "", nil)
	for _, want := range []string{`"role":"remediator"`, `"label":"Remediator"`, `"built_in":true`, `"name":"fix","label":"Carry out fixes","changes":true,"mine":true`} {
		if !strings.Contains(body, want) {
			t.Errorf("the People page is not told %s", want)
		}
	}
	events := u.activity()
	for _, want := range [][3]string{{"ada", "made a role", "ok"}, {"ada", "changed a role's permissions", "ok"}, {"ada", "changed what a person may also do", "ok"}, {"sam", "tried to carry out a fix", "refused"}} {
		if !recorded(events, want[0], want[1], want[2]) {
			t.Errorf("not on record: %v", want)
		}
	}
}

// Somebody trusted to manage people, but not to do everything, cannot use
// that to give themselves or anybody else what they do not hold.
func TestNobodyHandsOutMoreThanTheyHold(t *testing.T) {
	u := startShared(t, func(st *access.Store) {
		if err := st.PutRole(access.CustomRole{Name: "helpdesk", Label: "Help desk", Permissions: []access.Permission{access.ReadReports, access.ManagePeople, access.ManageRoles}}, false); err != nil {
			t.Fatal(err)
		}
		if err := st.Add("hal", "helpdesk", "hal has a long password", false); err != nil {
			t.Fatal(err)
		}
	})
	ada, hal := u.as("ada", adaPass), u.as("hal", "hal has a long password")
	for what, req := range map[string][2]string{
		"make an administrator":                   {"/api/people", `{"name":"mole","role":"admin"}`},
		"make someone who can fix":                {"/api/people", `{"name":"mole","role":"user"}`},
		"promote someone to administrator":        {"/api/people/sam", `{"role":"admin"}`},
		"give someone a permission they lack":     {"/api/people/eve", `{"also_allowed":["fix"]}`},
		"reset an administrator's password":       {"/api/people/ada", `{"reset":true}`},
		"stop an administrator":                   {"/api/people/ada", `{"disabled":true}`},
		"remove an administrator":                 {"/api/people/ada/remove", `{}`},
		"take a role from someone who holds more": {"/api/people/sam", `{"role":"helpdesk"}`},
		"give themselves more":                    {"/api/people/hal", `{"also_allowed":["fix"]}`},
		"make a role that can fix":                {"/api/roles", `{"name":"fixer","label":"Fixer","can":["fix"]}`},
		"add a permission to their own role":      {"/api/roles/helpdesk", `{"label":"Help desk","can":["read_reports","manage_people","manage_roles","fix"]}`},
	} {
		if code, body := hal.do("POST", req[0], req[1], nil); code != 403 && code != 409 {
			t.Errorf("help desk could %s: %d %s", what, code, body)
		}
	}
	if _, err := u.s.acc.Verify("ada", adaPass); err != nil {
		t.Error("an administrator's password was changed by someone who holds less")
	}
	// What they do hold, they can give: someone who only reads reports.
	if code, body := hal.do("POST", "/api/roles", `{"name":"reader","label":"Reader","can":["read_reports"]}`, nil); code != 200 {
		t.Fatalf("making a role within what they hold: %d %s", code, body)
	}
	code, body := hal.do("POST", "/api/people", `{"name":"rita","role":"reader"}`, nil)
	if code != 200 {
		t.Fatalf("adding someone within what they hold: %d %s", code, body)
	}
	// Someone they may change still cannot be given what they lack.
	for what, req := range map[string]string{"promote to administrator": `{"role":"admin"}`, "promote to user": `{"role":"user"}`, "give a permission they lack": `{"also_allowed":["fix"]}`} {
		if code, _ := hal.do("POST", "/api/people/rita", req, nil); code != 403 {
			t.Errorf("help desk could take someone they manage and %s: %d", what, code)
		}
	}
	if code, _ := hal.do("POST", "/api/people/rita", `{"reset":true}`, nil); code != 200 {
		t.Errorf("resetting the password of someone who holds less: %d", code)
	}
	// The page is told who is beyond them, so it can say so.
	_, list := hal.do("GET", "/api/people", "", nil)
	if !strings.Contains(list, `"name":"ada","role":"admin","also_allowed":[],"disabled":false,"must_change":false,"groups":[],"locked":true`) || !strings.Contains(list, `"name":"rita","role":"reader","also_allowed":[],"disabled":false,"must_change":true,"groups":[],"locked":false`) {
		t.Errorf("who is beyond the help desk: %s", list)
	}
	if !recorded(u.activity(), "hal", "changed a role", "refused") || !recorded(u.activity(), "hal", "made a role", "refused") {
		t.Error("the attempts are not on record")
	}
	// An administrator is not held back.
	if code, _ := ada.do("POST", "/api/people/hal", `{"role":"admin"}`, nil); code != 200 {
		t.Errorf("an administrator could not promote someone: %d", code)
	}
}

// stand puts stand-ins where the clients of the identity providers that
// are set up would be.
func (u *uiTest) stand(change func(*uiProviders)) {
	old := u.s.provs()
	next := &uiProviders{list: old.list, oidc: maps.Clone(old.oidc), saml: maps.Clone(old.saml), ldap: slices.Clone(old.ldap), broken: map[string]string{}}
	change(next)
	u.s.prov.Store(next)
}

const (
	dirAudit = "cn=security-audit,ou=groups,dc=corp,dc=example"
	dirStaff = "cn=staff,ou=groups,dc=corp,dc=example"
)

// withDirectory sets up a directory named corp-ldap, which gives a role to
// the groups named.
func withDirectory(t *testing.T, groups map[string]access.Role) func(*access.Store) {
	return func(st *access.Store) {
		if err := st.PutProvider(access.Provider{Name: "corp-ldap", Kind: access.KindLDAP, Label: "Example Corp", URL: "ldaps://directory.example.com", UserBase: "ou=people,dc=corp,dc=example", Groups: groups}); err != nil {
			t.Fatal(err)
		}
	}
}

// directoryStub stands in for a directory: it knows who is in which group,
// and each person's password is their name and "-directory-pass".
type directoryStub struct {
	mu     sync.Mutex
	people map[string][]string
	asked  []string
	down   bool
	// halfDown lists groups but fails when asked about one person.
	halfDown bool
	// more says it has more groups than it lists.
	more bool
}

func (d *directoryStub) set(change func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change()
}

func (d *directoryStub) Name() string                       { return "corp-ldap" }
func (d *directoryStub) Check(context.Context) (int, error) { return 2, nil }
func (d *directoryStub) SignIn(_ context.Context, name, password string) (access.Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.asked = append(d.asked, name)
	groups, known := d.people[name]
	switch {
	case d.down:
		return access.Identity{}, errors.New("connection refused")
	case known && password == name+"-directory-pass":
		return access.Identity{Name: name, Display: upperInitial(name) + " of Example Corp", Groups: groups}, nil
	}
	return access.Identity{}, access.ErrSignIn
}

func (d *directoryStub) Lookup(_ context.Context, name string) (access.Identity, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down || d.halfDown {
		return access.Identity{}, false, errors.New("connection refused")
	}
	groups, known := d.people[name]
	return access.Identity{Name: name, Display: upperInitial(name) + " of Example Corp", Groups: groups}, known, nil
}

func (d *directoryStub) Groups(context.Context) ([]access.DirectoryGroup, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return nil, false, errors.New("connection refused")
	}
	in := map[string][]string{}
	for name, groups := range d.people {
		for _, g := range groups {
			in[g] = append(in[g], name)
		}
	}
	var out []access.DirectoryGroup
	for _, id := range slices.Sorted(maps.Keys(in)) {
		slices.Sort(in[id])
		out = append(out, access.DirectoryGroup{ID: id, Name: strings.TrimPrefix(strings.SplitN(id, ",", 2)[0], "cn="), Members: in[id], Count: len(in[id])})
	}
	return out, d.more, nil
}

func TestSigningInWithADirectoryPassword(t *testing.T) {
	u := startShared(t, withDirectory(t, map[string]access.Role{dirStaff: access.User, dirAudit: access.Auditor}))
	dir := &directoryStub{people: map[string][]string{"grace": {dirStaff, dirAudit}, "mallory": {"cn=sales,ou=groups,dc=corp,dc=example"}}}
	u.stand(func(p *uiProviders) { p.ldap = []uiDirectory{dir} })
	in := func(name, password string) (*uiTest, int, string) {
		b := u.browser()
		body, _ := json.Marshal(map[string]string{"name": name, "password": password})
		code, out := b.do("POST", "/auth/sign-in", string(body), nil)
		return b, code, out
	}
	grace, code, _ := in("Grace", "grace-directory-pass")
	if code != 200 {
		t.Fatalf("a directory sign-in: %d", code)
	}
	_, body := grace.do("GET", "/api/state", "", nil)
	var st struct{ Me uiMe }
	_ = json.Unmarshal([]byte(body), &st)
	// In two mapped groups: what either role allows.
	if st.Me.Name != "grace" || st.Me.Display != "Grace of Example Corp" || st.Me.Label != "Auditor and User" || st.Me.Source != "provider" || !st.Me.Can["scan"] || !st.Me.Can["read_activity"] || st.Me.Can["fix"] {
		t.Errorf("who the console thinks signed in: %+v", st.Me)
	}
	if code, _ := grace.do("POST", "/auth/password", `{"current":"x","new":"a new long password"}`, nil); code != http.StatusConflict {
		t.Errorf("changing a directory password in Krino: %d", code)
	}
	if _, code, _ := in("grace", "wrong password"); code != 401 {
		t.Errorf("a wrong directory password: %d", code)
	}
	if _, code, out := in("mallory", "mallory-directory-pass"); code != 403 || !strings.Contains(out, "not been given a role") {
		t.Errorf("accepted by the directory with no role: %d %s", code, out)
	}
	// A name Krino has an account for is never offered to the directory,
	// right password or wrong.
	dir.set(func() { dir.asked = nil })
	if _, code, _ := in("ada", adaPass); code != 200 {
		t.Errorf("a Krino account, with a directory set: %d", code)
	}
	if _, code, _ := in("sam", "not sam's password"); code != 401 || len(dir.asked) != 0 {
		t.Errorf("a Krino account's password was offered to the directory: %d %v", code, dir.asked)
	}
	// The directory being unreachable is said plainly, and is not a wrong password.
	dir.set(func() { dir.down = true })
	if _, code, out := in("grace", "grace-directory-pass"); code != http.StatusBadGateway || !strings.Contains(out, "could not be reached") {
		t.Errorf("an unreachable directory: %d %s", code, out)
	}
	dir.set(func() { dir.down = false })
	// Guessing a directory password is slowed like any other.
	for range 5 {
		in("grace", "guess")
	}
	if _, code, _ := in("grace", "grace-directory-pass"); code != http.StatusTooManyRequests {
		t.Errorf("after five wrong directory passwords: %d", code)
	}
	events := u.activity()
	if !recorded(events, "grace", "signed in", "ok") || !recorded(events, "mallory", "tried to sign in", "refused") {
		t.Errorf("directory sign-ins are not on record")
	}
	raw, _ := os.ReadFile(u.s.activity.Path)
	if strings.Contains(string(raw), "grace-directory-pass") {
		t.Error("a directory password is in the activity record")
	}
	if _, body := u.browser().do("GET", "/auth/options", "", nil); !strings.Contains(body, `"password":true`) {
		t.Errorf("the sign-in page is not told to offer a password: %s", body)
	}
}

// samlStub stands in for a SAML provider's answers; checking the signed
// statement itself is tested where it is done, in pkg/access.
type samlStub struct {
	binding string
	// ends is when its certificate runs out; far off when not set.
	ends time.Time
}

func (s *samlStub) Metadata() []byte { return []byte("<md/>") }
func (s *samlStub) Expires() time.Time {
	if s.ends.IsZero() {
		return time.Now().Add(1000 * time.Hour)
	}
	return s.ends
}
func (s *samlStub) Begin() (string, string, error) {
	s.binding = "browser-binding"
	return "https://idp.example.com/sso?SAMLRequest=x&RelayState=relay-1", s.binding, nil
}
func (s *samlStub) Receive(response, relay string) (string, error) {
	if relay != "relay-1" || response != "signed-statement" {
		return "", errors.New("not accepted")
	}
	return "ticket-1", nil
}
func (s *samlStub) Claim(ticket, binding string) (access.Identity, error) {
	if ticket != "ticket-1" || binding != s.binding {
		return access.Identity{}, errors.New("not this browser")
	}
	return access.Identity{Name: "grace@corp.example", Display: "Grace Hopper", Email: "grace@corp.example", Groups: []string{"security-audit"}}, nil
}

func TestASAMLProviderPostsBackFromItsOwnSite(t *testing.T) {
	u := startShared(t, func(st *access.Store) {
		if err := st.PutProvider(access.Provider{Name: "corp", Kind: access.KindSAML, IDPEntity: "https://idp.example.com", SSOURL: "https://idp.example.com/sso", IDPCerts: []string{testCertificate(t)},
			Groups: map[string]access.Role{"security-audit": access.Auditor}}); err != nil {
			t.Fatal(err)
		}
	})
	u.stand(func(p *uiProviders) { p.saml["corp"] = &samlStub{} })
	b := u.browser()
	if code, _ := b.do("GET", "/auth/provider/corp", "", nil); code != http.StatusSeeOther {
		t.Fatalf("starting: %d", code)
	}
	// The provider has the browser post a form from the provider's own
	// site. That one address takes it; no other does.
	post := func(b *uiTest, path, form string) (int, string) {
		req, _ := http.NewRequest("POST", u.base+path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://idp.example.com")
		res, err := b.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode, res.Header.Get("Location")
	}
	if code, _ := post(b, "/api/scans", "kind=image&target=registry.example%2Fa%3A1"); code != 403 {
		t.Errorf("a form posted from another site to another address: %d", code)
	}
	if code, to := post(b, "/auth/saml/corp/acs", "SAMLResponse=forged&RelayState=relay-1"); code != http.StatusSeeOther || to != "/sign-in?why=provider" {
		t.Errorf("a statement that was not accepted: %d %s", code, to)
	}
	code, to := post(b, "/auth/saml/corp/acs", "SAMLResponse=signed-statement&RelayState=relay-1")
	if code != http.StatusSeeOther || to != "/auth/saml/corp/finish?t=ticket-1" {
		t.Fatalf("an accepted statement: %d %s", code, to)
	}
	// Another browser that learns the ticket cannot use it.
	if code, _ := u.browser().do("GET", to, "", nil); code != http.StatusSeeOther {
		t.Errorf("finishing in another browser: %d", code)
	}
	if code, _ := u.browser().do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") }); code != 401 {
		t.Errorf("another browser was signed in: %d", code)
	}
	if code, _ := b.do("GET", to, "", nil); code != http.StatusSeeOther {
		t.Fatalf("finishing: %d", code)
	}
	_, body := b.do("GET", "/api/state", "", nil)
	var st struct{ Me uiMe }
	_ = json.Unmarshal([]byte(body), &st)
	if st.Me.Name != "grace@corp.example" || st.Me.Label != "Auditor" || st.Me.Source != "provider" {
		t.Errorf("who the console thinks signed in: %+v", st.Me)
	}
	if code, body := u.browser().do("GET", "/auth/saml/corp/metadata", "", nil); code != 200 || body != "<md/>" {
		t.Errorf("the console's metadata: %d %s", code, body)
	}
	if code, _ := u.browser().do("GET", "/auth/saml/other/metadata", "", nil); code != 404 {
		t.Errorf("metadata for a provider that is not set: %d", code)
	}
	// A statement signed with a certificate past its end date is not
	// believed, so the page says when that date is near, and when it has
	// passed.
	ada := u.as("ada", adaPass)
	for what, c := range map[string]struct {
		ends time.Time
		want string
	}{"far off": {time.Now().Add(90 * 24 * time.Hour), ""}, "near": {time.Now().Add(5 * 24 * time.Hour), "Its signing certificate runs out on "}, "passed": {time.Now().Add(-24 * time.Hour), "so nobody can sign in through it"}} {
		u.stand(func(p *uiProviders) { p.saml["corp"] = &samlStub{ends: c.ends} })
		_, list := ada.do("GET", "/api/providers", "", nil)
		if has := strings.Contains(list, `"warning"`); has != (c.want != "") || !strings.Contains(list, c.want) {
			t.Errorf("a certificate whose end date is %s: %s", what, list)
		}
	}
}

// me is what the console tells a browser about who is signed in.
func (u *uiTest) me() (uiMe, int) {
	code, body := u.do("GET", "/api/state", "", func(r *http.Request) { r.Header.Set("X-Krino-Console", "1") })
	var st struct{ Me uiMe }
	_ = json.Unmarshal([]byte(body), &st)
	return st.Me, code
}

// A group is given roles and permissions once, and everyone in it holds
// them, from their next request, for as long as they are in it.
func TestAGroupGivesEveryoneInItWhatItGives(t *testing.T) {
	u := startShared(t, func(st *access.Store) {
		if err := st.PutRole(access.CustomRole{Name: "helpdesk", Label: "Help desk", Permissions: []access.Permission{access.ReadReports, access.ManagePeople}}, false); err != nil {
			t.Fatal(err)
		}
		if err := st.Add("hal", "helpdesk", "hal has a long password", false); err != nil {
			t.Fatal(err)
		}
	})
	ada, eve, hal := u.as("ada", adaPass), u.as("eve", evePass), u.as("hal", "hal has a long password")
	if me, _ := eve.me(); me.Can["scan"] || me.Can["fix"] {
		t.Fatalf("an auditor to begin with: %+v", me)
	}
	if code, body := ada.do("POST", "/api/groups", `{"name":"fixers","label":"Fixers","roles":["user"],"also_allowed":["fix"],"members":["eve","sam"]}`, nil); code != 200 {
		t.Fatalf("making a group: %d %s", code, body)
	}
	// Eve was signed in already, and did not have to sign in again.
	me, _ := eve.me()
	if !me.Can["scan"] || !me.Can["fix"] || !me.Can["read_activity"] || me.Can["connect"] || me.Label != "Auditor and User, plus 1 more permission" {
		t.Errorf("someone put in a group that scans and fixes: %+v", me)
	}
	if code, body := eve.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/a:1"}`, nil); code != 202 {
		t.Errorf("someone in a group that scans could not scan: %d %s", code, body)
	}
	_, list := ada.do("GET", "/api/people", "", nil)
	if !strings.Contains(list, `"name":"eve","role":"auditor","also_allowed":[],"disabled":false,"must_change":false,"groups":["Fixers"]`) {
		t.Errorf("the list of people does not say who is in the group: %s", list)
	}
	_, list = ada.do("GET", "/api/groups", "", nil)
	if !strings.Contains(list, `"name":"fixers","label":"Fixers","roles":["user"],"also_allowed":["fix"],"members":["eve","sam"]`) || !strings.Contains(list, `"accounts":["ada","eve","hal","sam"]`) {
		t.Errorf("the list of groups: %s", list)
	}

	// Nobody hands out through a group what they do not hold themselves.
	for what, req := range map[string][2]string{
		"make a group that fixes":                {"/api/groups", `{"name":"mine","label":"Mine","roles":["helpdesk"],"also_allowed":["fix"],"members":["hal"]}`},
		"make a group of administrators":         {"/api/groups", `{"name":"mine","label":"Mine","roles":["admin"],"members":["hal"]}`},
		"join a group that holds more":           {"/api/groups/fixers", `{"label":"Fixers","roles":["user"],"also_allowed":["fix"],"members":["eve","sam","hal"]}`},
		"empty a group that holds more":          {"/api/groups/fixers", `{"label":"Fixers","roles":["helpdesk"],"members":[]}`},
		"remove a group that holds more":         {"/api/groups/fixers/remove", `{}`},
		"follow a provider's group for a fixer":  {"/api/groups", `{"name":"mine","label":"Mine","roles":["user"],"synced_from":[{"provider":"corp","group":"everyone"}]}`},
		"give a role a group's members lack too": {"/api/people/eve", `{"role":"user"}`},
	} {
		if code, body := hal.do("POST", req[0], req[1], nil); code != 403 {
			t.Errorf("help desk could %s: %d %s", what, code, body)
		}
	}
	if me, _ := hal.me(); me.Can["fix"] || me.Can["scan"] {
		t.Errorf("help desk gave itself more: %+v", me)
	}
	// What they hold, they can give through a group.
	if code, body := hal.do("POST", "/api/groups", `{"name":"desk","label":"Desk","roles":["helpdesk"],"members":["sam"]}`, nil); code != 200 {
		t.Errorf("a group within what its maker holds: %d %s", code, body)
	}
	// A group names roles and people that exist.
	for what, body := range map[string]string{"a role that is not there": `{"name":"x1","label":"X","roles":["wizard"]}`, "a person who is not there": `{"name":"x1","label":"X","roles":["auditor"],"members":["nobody"]}`,
		"a made-up permission": `{"name":"x1","label":"X","roles":["auditor"],"also_allowed":["everything"]}`, "a provider that is not set up": `{"name":"x1","label":"X","roles":["auditor"],"synced_from":[{"provider":"corp","group":"g"}]}`,
		"a name with spaces": `{"name":"my group","label":"X","roles":["auditor"]}`, "the name of a group there is": `{"name":"fixers","label":"X","roles":["auditor"]}`} {
		if code, out := ada.do("POST", "/api/groups", body, nil); code != 400 {
			t.Errorf("a group with %s: %d %s", what, code, out)
		}
	}
	// A role a group gives cannot be removed from under it.
	if code, _ := ada.do("POST", "/api/roles/helpdesk/remove", `{}`, nil); code == 200 {
		t.Error("a role that a group gives was removed")
	}

	// Out of the group, it is gone at once. A removed account leaves its groups.
	if code, body := ada.do("POST", "/api/groups/fixers", `{"label":"Fixers","roles":["user"],"also_allowed":["fix"],"members":["sam"]}`, nil); code != 200 {
		t.Fatalf("changing a group: %d %s", code, body)
	}
	if me, _ := eve.me(); me.Can["scan"] || me.Can["fix"] || me.Label != "Auditor" {
		t.Errorf("someone taken out of a group: %+v", me)
	}
	if code, _ := ada.do("POST", "/api/people/sam/remove", `{}`, nil); code != 200 {
		t.Fatal("removing a person")
	}
	if _, list = ada.do("GET", "/api/groups", "", nil); strings.Contains(list, `"sam"`) {
		t.Errorf("a removed person is still in a group: %s", list)
	}
	if code, _ := ada.do("POST", "/api/groups/fixers/remove", `{}`, nil); code != 200 {
		t.Error("removing a group")
	}
	events := u.activity()
	if !recorded(events, "ada", "made a group", "ok") || !recorded(events, "hal", "made a group", "refused") || !recorded(events, "hal", "removed a group", "refused") || !recorded(events, "ada", "removed a group", "ok") {
		t.Error("what was done to groups is not on record")
	}
}

// The last way to be an administrator can be a group. It is not lost by
// emptying or removing that group.
func TestTheLastAdministratorCanBeAGroup(t *testing.T) {
	u := startShared(t, nil)
	ada := u.as("ada", adaPass)
	if code, body := ada.do("POST", "/api/groups", `{"name":"owners","label":"Owners","roles":["admin"],"members":["sam"]}`, nil); code != 200 {
		t.Fatalf("making a group of administrators: %d %s", code, body)
	}
	sam := u.as("sam", samPass)
	if me, _ := sam.me(); !me.Can["manage_people"] || !me.Can["fix"] {
		t.Fatalf("someone in a group of administrators: %+v", me)
	}
	// Sam, through the group, is now enough for ada to step down.
	if code, body := sam.do("POST", "/api/people/ada", `{"role":"auditor"}`, nil); code != 200 {
		t.Fatalf("with an administrator left, another could not step down: %d %s", code, body)
	}
	for what, req := range map[string][2]string{"empty the group": {"/api/groups/owners", `{"label":"Owners","roles":["admin"],"members":[]}`}, "take the role from the group": {"/api/groups/owners", `{"label":"Owners","roles":["user"],"members":["sam"]}`},
		"remove the group": {"/api/groups/owners/remove", `{}`}, "stop its only member": {"/api/people/sam", `{"disabled":true}`}, "remove its only member": {"/api/people/sam/remove", `{}`}} {
		if code, body := sam.do("POST", req[0], req[1], nil); code == 200 {
			t.Errorf("the last administrator could %s: %s", what, body)
		}
	}
	if me, code := sam.me(); code != 200 || !me.Can["manage_people"] {
		t.Errorf("nobody administers the console any more: %d %+v", code, me)
	}
}

// A Krino group follows a group in the organisation's directory. Who is in
// it is the directory's to say, and Krino asks again on a schedule and when
// told to.
func TestAGroupFollowsAGroupInTheDirectory(t *testing.T) {
	u := startShared(t, withDirectory(t, nil))
	dir := &directoryStub{people: map[string][]string{"grace": {dirAudit, dirStaff}, "lin": {dirAudit}, "ned": {dirStaff}}}
	u.stand(func(p *uiProviders) { p.ldap = []uiDirectory{dir} })
	ada := u.as("ada", adaPass)
	in := func(name string) (*uiTest, int) {
		b := u.browser()
		body, _ := json.Marshal(map[string]string{"name": name, "password": name + "-directory-pass"})
		code, _ := b.do("POST", "/auth/sign-in", string(body), nil)
		return b, code
	}
	// The directory vouches for them, but nothing gives them a role yet.
	if _, code := in("grace"); code != 403 {
		t.Fatalf("someone with no role was let in: %d", code)
	}
	// The directory's groups are offered to choose from, with who is in each.
	if code, body := ada.do("POST", "/api/groups/sync", `{}`, nil); code != 200 {
		t.Fatalf("checking the directory: %d %s", code, body)
	}
	_, list := ada.do("GET", "/api/groups", "", nil)
	if !strings.Contains(list, `{"id":"`+dirAudit+`","name":"security-audit","count":2,"members":["grace","lin"]}`) || !strings.Contains(list, `"name":"corp-ldap","label":"Example Corp","kind":"ldap","listed":true`) {
		t.Fatalf("the directory's groups are not offered: %s", list)
	}
	// A directory with more groups than it lists is said to have more, so
	// that nobody takes the list for all there is.
	if strings.Contains(list, `"more":true`) {
		t.Errorf("a directory that listed everything is said to have more: %s", list)
	}
	dir.set(func() { dir.more = true })
	ada.do("POST", "/api/groups/sync", `{}`, nil)
	if _, list := ada.do("GET", "/api/groups", "", nil); !strings.Contains(list, `"more":true`) {
		t.Errorf("a directory with more groups than it lists is not said to: %s", list)
	}
	dir.set(func() { dir.more = false })
	// Capitals do not matter to a directory, so they do not matter here.
	follow := `{"name":"auditors","label":"Security audit","roles":["auditor"],"synced_from":[{"provider":"corp-ldap","group":"CN=Security-Audit,OU=Groups,DC=corp,DC=example"}]}`
	if code, body := ada.do("POST", "/api/groups", follow, nil); code != 200 {
		t.Fatalf("following a directory group: %d %s", code, body)
	}
	grace, code := in("grace")
	lin, code2 := in("lin")
	if code != 200 || code2 != 200 {
		t.Fatalf("people in a followed group could not sign in: %d %d", code, code2)
	}
	if me, _ := grace.me(); me.Label != "Auditor" || !me.Can["read_activity"] || me.Can["scan"] {
		t.Errorf("someone in a followed group: %+v", me)
	}
	if _, code := in("ned"); code != 403 {
		t.Errorf("someone in no followed group was let in: %d", code)
	}

	// Nothing changed in the directory: nothing changes here.
	sync := func() (changed, out int) {
		t.Helper()
		code, body := ada.do("POST", "/api/groups/sync", `{}`, nil)
		var got struct {
			Changed   int `json:"changed"`
			SignedOut int `json:"signed_out"`
		}
		if err := json.Unmarshal([]byte(body), &got); err != nil || code != 200 {
			t.Fatalf("checking the directory: %d %s", code, body)
		}
		return got.Changed, got.SignedOut
	}
	if changed, out := sync(); changed != 0 || out != 0 {
		t.Errorf("a check with nothing changed: %d changed, %d signed out", changed, out)
	}
	// Grace is taken out of the audit group and put in another that is now
	// followed too; Lin leaves the organisation.
	if code, body := ada.do("POST", "/api/groups", `{"name":"staff","label":"Staff","roles":["user"],"synced_from":[{"provider":"corp-ldap","group":"`+dirStaff+`"}]}`, nil); code != 200 {
		t.Fatalf("following a second group: %d %s", code, body)
	}
	if me, _ := grace.me(); me.Label != "Auditor and User" {
		t.Errorf("in two followed groups: %+v", me)
	}
	// Each is signed in on a second browser as well: still one person each.
	graceToo, _ := in("grace")
	linToo, _ := in("lin")
	dir.set(func() { dir.people["grace"] = []string{dirStaff}; delete(dir.people, "lin") })
	// Until Krino asks again, it goes by what it was last told.
	if me, _ := grace.me(); !me.Can["read_activity"] {
		t.Errorf("groups changed before the directory was asked: %+v", me)
	}
	if changed, out := sync(); changed != 1 || out != 1 {
		t.Errorf("after the directory changed: %d changed, %d signed out", changed, out)
	}
	if me, code := grace.me(); code != 200 || me.Label != "User" || me.Can["read_activity"] || !me.Can["scan"] {
		t.Errorf("someone moved between groups in the directory: %d %+v", code, me)
	}
	if _, code := lin.me(); code != 401 {
		t.Errorf("someone the directory no longer has is still signed in: %d", code)
	}
	if me, _ := graceToo.me(); me.Label != "User" {
		t.Errorf("the same person's other browser was not brought up to date: %+v", me)
	}
	if _, code := linToo.me(); code != 401 {
		t.Errorf("the other browser of someone the directory no longer has is still signed in: %d", code)
	}
	// Taken out of every followed group, a person holds nothing and is out.
	dir.set(func() { dir.people["grace"] = nil })
	sync()
	if _, code := grace.me(); code != 401 {
		t.Errorf("someone in no followed group is still signed in: %d", code)
	}
	dir.set(func() { dir.people["grace"] = []string{dirStaff} })
	grace, _ = in("grace")

	// A directory that cannot be asked takes nothing from anybody, and the
	// page is told why.
	dir.set(func() { dir.down = true })
	if changed, out := sync(); changed != 0 || out != 0 {
		t.Errorf("an unreachable directory: %d changed, %d signed out", changed, out)
	}
	if me, code := grace.me(); code != 200 || !me.Can["scan"] {
		t.Errorf("an unreachable directory took a role away: %d %+v", code, me)
	}
	if _, list = ada.do("GET", "/api/groups", "", nil); !strings.Contains(list, `"failed":"Connection refused"`) {
		t.Errorf("the page is not told the directory could not be asked: %s", list)
	}
	dir.set(func() { dir.down = false })
	// The same when it fails part of the way through: not being able to
	// ask about someone is not the same as being told they have gone.
	dir.set(func() { dir.halfDown = true })
	if changed, out := sync(); changed != 0 || out != 0 {
		t.Errorf("a directory that failed part of the way: %d changed, %d signed out", changed, out)
	}
	if _, code := grace.me(); code != 200 {
		t.Errorf("a directory that failed part of the way signed someone out: %d", code)
	}
	dir.set(func() { dir.halfDown = false })

	// The schedule does the same without being asked.
	dir.set(func() { delete(dir.people, "grace") })
	u.s.syncGroups(context.Background())
	if _, code := grace.me(); code != 401 {
		t.Errorf("the scheduled check left someone signed in: %d", code)
	}
	// Removing the provider leaves no group following it.
	if code, body := ada.do("POST", "/api/providers/corp-ldap/remove", `{}`, nil); code != 200 {
		t.Fatalf("removing the directory: %d %s", code, body)
	}
	if _, list = ada.do("GET", "/api/groups", "", nil); strings.Contains(list, "synced_from") {
		t.Errorf("a group still follows a removed provider: %s", list)
	}
	events := u.activity()
	if !recorded(events, "lin", "signed out by group sync", "ok") || !recorded(events, "grace", "groups changed by group sync", "ok") || !recorded(events, "ada", "synced groups", "ok") {
		t.Error("what group sync did is not on record")
	}
}

// An administrator sets up an identity provider from the page. It is on the
// sign-in page as soon as it is saved, and nothing else is.
func TestAnIdentityProviderIsSetUpFromThePage(t *testing.T) {
	u := startShared(t, func(st *access.Store) {
		if err := st.PutRole(access.CustomRole{Name: "setup", Label: "Set-up", Permissions: []access.Permission{access.ReadReports, access.ManageSettings}}, false); err != nil {
			t.Fatal(err)
		}
		if err := st.Add("sue", "setup", "sue has a long password", false); err != nil {
			t.Fatal(err)
		}
	})
	ada, sue := u.as("ada", adaPass), u.as("sue", "sue has a long password")
	options := func() string {
		_, body := u.browser().do("GET", "/auth/options", "", nil)
		return body
	}
	// With nothing set up, the sign-in page offers a name and password and
	// no provider at all.
	if got := options(); !strings.Contains(got, `"providers":[]`) || strings.Contains(got, "Okta") || strings.Contains(got, "Microsoft") {
		t.Fatalf("the sign-in page before anything is set up: %s", got)
	}
	// The page is told every type it could add, to build the form from.
	_, list := ada.do("GET", "/api/providers", "", nil)
	for _, want := range []string{`"type":"entra"`, `"type":"google"`, `"type":"aws"`, `"type":"cognito"`, `"type":"okta"`, `"type":"keycloak"`, `"type":"active-directory"`, `"type":"ldap"`, `"type":"oidc"`, `"type":"saml"`, `"providers":[]`} {
		if !strings.Contains(list, want) {
			t.Errorf("the page is not told about %s", want)
		}
	}

	add := `{"name":"okta","type":"okta","label":"Example Corp","fields":{"okta_domain":"example.okta.com","client_id":"krino","client_secret":"the-okta-client-secret"},"rules":[{"kind":"group","value":"krino-auditors","role":"auditor"},{"kind":"domain","value":"example.com","role":"user"}]}`
	code, body := ada.do("POST", "/api/providers", add, nil)
	if code != 200 || !strings.Contains(body, u.base+"/auth/provider/okta/return") {
		t.Fatalf("adding a provider, and being told what to register there: %d %s", code, body)
	}
	if got := options(); !strings.Contains(got, `"providers":[{"name":"okta","label":"Example Corp"}]`) {
		t.Errorf("the sign-in page after a provider is set up: %s", got)
	}
	if code, _ := u.browser().do("GET", "/auth/provider/okta", "", nil); code == 404 {
		t.Error("a provider just set up cannot be used without a restart")
	}
	// The secret typed is kept in a private file, and said nowhere.
	secret := filepath.Join(u.s.opt.dir, "secrets", "okta-client_secret")
	if info, err := os.Stat(secret); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the secret's file: %v %v", info, err)
	}
	_, list = ada.do("GET", "/api/providers", "", nil)
	settings, _ := os.ReadFile(filepath.Join(u.s.opt.dir, uiAccessFile))
	record, _ := os.ReadFile(u.s.activity.Path)
	for where, text := range map[string]string{"the page": list, "the settings file": string(settings), "the activity record": string(record)} {
		if strings.Contains(text, "the-okta-client-secret") {
			t.Errorf("the provider's secret is in %s", where)
		}
	}
	if !strings.Contains(list, `"issuer":"https://example.okta.com"`) || !strings.Contains(list, `{"kind":"group","value":"krino-auditors","role":"auditor"}`) || !strings.Contains(list, `"reach":2`) {
		t.Errorf("the provider as the page is shown it: %s", list)
	}
	// Changing it without typing the secret again keeps the secret.
	code, body = ada.do("POST", "/api/providers", `{"name":"okta","type":"oidc","label":"Example Corp","fields":{"issuer":"https://example.okta.com","client_id":"krino","scopes":"groups"},"rules":[{"kind":"group","value":"krino-auditors","role":"auditor"}]}`, nil)
	if code != 200 {
		t.Fatalf("changing a provider: %d %s", code, body)
	}
	if ps, _ := u.s.acc.Providers(); len(ps) != 1 || ps[0].ClientSecret != "file:"+secret || len(ps[0].Domains) != 0 {
		t.Errorf("a changed provider: %+v", ps)
	}

	// Someone who manages settings but is no administrator cannot make a
	// provider hand out what they do not hold.
	for what, req := range map[string]string{"give everyone it vouches for the administrator role": `{"name":"mine","type":"google","fields":{"client_id":"x"},"rules":[{"kind":"everyone","role":"admin"}]}`,
		"give a group the user role": `{"name":"mine","type":"google","fields":{"client_id":"x"},"rules":[{"kind":"group","value":"g","role":"user"}]}`} {
		if code, body := sue.do("POST", "/api/providers", req, nil); code != 403 {
			t.Errorf("someone who is no administrator could %s: %d %s", what, code, body)
		}
	}
	// One that gives nobody anything yet is theirs to add; a group gives the roles later.
	if code, body := sue.do("POST", "/api/providers", `{"name":"google","type":"google","fields":{"client_id":"x"}}`, nil); code != 200 {
		t.Errorf("adding a provider that gives nobody a role yet: %d %s", code, body)
	}
	// Whoever says where a provider's answers come from says who is in its
	// groups. So a provider that gives more than they hold, by a rule or
	// through a group that follows it, is not theirs to point elsewhere,
	// to take the place of, or to remove.
	if code, body := ada.do("POST", "/api/groups", `{"name":"owners","label":"Owners","roles":["admin"],"synced_from":[{"provider":"google","group":"owners@example.com"}]}`, nil); code != 200 {
		t.Fatalf("a group that follows the provider: %d %s", code, body)
	}
	for what, req := range map[string][2]string{
		"point a provider administrators come through at another issuer": {"/api/providers", `{"name":"google","type":"oidc","fields":{"issuer":"https://sue.example.net","client_id":"x"}}`},
		"replace it with a directory of their own":                       {"/api/providers", `{"name":"google","type":"ldap","fields":{"url":"ldaps://sue.example.net","user_base":"ou=people,dc=sue"}}`},
		"point a provider with a rule for auditors elsewhere":            {"/api/providers", `{"name":"okta","type":"oidc","fields":{"issuer":"https://sue.example.net","client_id":"x"}}`},
		"remove a provider administrators come through":                  {"/api/providers/google/remove", `{}`},
	} {
		if code, body := sue.do("POST", req[0], req[1], nil); code != 403 {
			t.Errorf("someone who is no administrator could %s: %d %s", what, code, body)
		}
	}
	if ps, _ := u.s.acc.Providers(); len(ps) != 2 || ps[0].Issuer != "https://accounts.google.com" || ps[1].Issuer != "https://example.okta.com" {
		t.Errorf("a provider was changed by someone who holds less than it gives: %+v", ps)
	}
	if code, body := ada.do("POST", "/api/groups/owners/remove", `{}`, nil); code != 200 {
		t.Fatalf("removing the group again: %d %s", code, body)
	}
	// Settings that could not work or would not be safe are refused in words.
	for what, req := range map[string]string{
		"an issuer that is not HTTPS":       `{"name":"bad","type":"oidc","fields":{"issuer":"http://idp.example.com","client_id":"x"}}`,
		"no tenant":                         `{"name":"bad","type":"entra","fields":{"client_id":"x"}}`,
		"a directory without encryption":    `{"name":"bad","type":"ldap","fields":{"url":"ldap://directory.example.com","user_base":"ou=people,dc=example,dc=com"}}`,
		"a key pasted as the certificate":   `{"name":"bad","type":"ldap","fields":{"url":"ldaps://directory.example.com","user_base":"ou=people,dc=example,dc=com","ca":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"}}`,
		"metadata that is not metadata":     `{"name":"bad","type":"saml","fields":{"metadata":"<html>not metadata</html>"}}`,
		"a type Krino does not know":        `{"name":"bad","type":"kerberos","fields":{}}`,
		"a role that is not there":          `{"name":"bad","type":"google","fields":{"client_id":"x"},"rules":[{"kind":"everyone","role":"wizard"}]}`,
		"a name that would not fit a link":  `{"name":"Bad Name","type":"google","fields":{"client_id":"x"}}`,
		"a setting the page does not offer": `{"name":"bad","type":"google","fields":{"client_id":"x"},"ca_file":"/etc/passwd"}`,
	} {
		if code, body := ada.do("POST", "/api/providers", req, nil); code != 400 {
			t.Errorf("a provider with %s: %d %s", what, code, body)
		}
	}
	if ps, _ := u.s.acc.Providers(); len(ps) != 2 {
		t.Errorf("a refused provider was kept: %+v", ps)
	}
	// Removed, it is off the sign-in page at once.
	if code, _ := ada.do("POST", "/api/providers/okta/remove", `{}`, nil); code != 200 {
		t.Fatal("removing a provider")
	}
	if got := options(); strings.Contains(got, "okta") || !strings.Contains(got, `"name":"google"`) {
		t.Errorf("the sign-in page after a provider is removed: %s", got)
	}
	events := u.activity()
	if !recorded(events, "ada", "set up an identity provider", "ok") || !recorded(events, "sue", "set up an identity provider", "refused") || !recorded(events, "ada", "removed an identity provider", "ok") {
		t.Error("changes to identity providers are not on record")
	}

	// A console started with --lock-providers takes them from the command line only.
	u.s.opt.lockProviders = true
	if code, _ := ada.do("POST", "/api/providers", add, nil); code != http.StatusConflict {
		t.Errorf("adding a provider to a locked console: %d", code)
	}
	if code, _ := ada.do("POST", "/api/providers/google/remove", `{}`, nil); code != http.StatusConflict {
		t.Errorf("removing a provider from a locked console: %d", code)
	}
}

// The sign-in settings an administrator chooses are in use at once.
func TestSignInSettingsApplyAtOnce(t *testing.T) {
	u := startShared(t, nil)
	ada := u.as("ada", adaPass)
	_, body := ada.do("GET", "/api/settings", "", nil)
	if !strings.Contains(body, `"settings":{"idle_minutes":60,"session_hours":10,"min_password":12,"wrong_tries":5,"sync_minutes":15}`) {
		t.Fatalf("the settings to begin with: %s", body)
	}
	for what, req := range map[string]string{"a shorter password than Krino allows": `{"min_password":6}`, "never signing out": `{"session_hours":1000}`, "one wrong password": `{"wrong_tries":1}`, "checking groups every minute": `{"sync_minutes":1}`, "a setting there is not": `{"allow_root":true}`} {
		if code, out := ada.do("POST", "/api/settings", req, nil); code != 400 {
			t.Errorf("settings with %s: %d %s", what, code, out)
		}
	}
	if code, out := ada.do("POST", "/api/settings", `{"idle_minutes":30,"session_hours":8,"min_password":20,"wrong_tries":3,"sync_minutes":5}`, nil); code != 200 {
		t.Fatalf("changing the settings: %d %s", code, out)
	}
	// A new password is as long as the setting says.
	if code, out := ada.do("POST", "/auth/password", `{"current":"`+adaPass+`","new":"fifteen letters"}`, nil); code == 200 || !strings.Contains(out, "20") {
		t.Errorf("a password shorter than the setting: %d %s", code, out)
	}
	// Three wrong passwords, not five, now lock a name for a while.
	for range 3 {
		u.browser().do("POST", "/auth/sign-in", `{"name":"sam","password":"a wrong password"}`, nil)
	}
	if code, _ := u.browser().do("POST", "/auth/sign-in", `{"name":"sam","password":"`+samPass+`"}`, nil); code != http.StatusTooManyRequests {
		t.Errorf("after three wrong passwords with the setting at three: %d", code)
	}
	// They are kept, for the next start.
	if got := (&access.Store{Path: filepath.Join(u.s.opt.dir, uiAccessFile)}).Settings(); got.IdleMinutes != 30 || got.SyncMinutes != 5 {
		t.Errorf("the settings as kept: %+v", got)
	}
	if !recorded(u.activity(), "ada", "changed the sign-in settings", "ok") {
		t.Error("a change to the settings is not on record")
	}
}

// testCertificate is a certificate nothing is ever signed with, in the form
// a provider's settings keep one in.
func testCertificate(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}
