package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/access"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/notify"
)

// outside stands in for Slack, Jira and the rest. It is reached under the
// name example.com, as the real ones are reached under theirs.
type outside struct {
	mu     sync.Mutex
	paths  []string
	bodies []string
	fail   atomic.Bool
}

func (o *outside) got() (paths, bodies []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.paths...), append([]string(nil), o.bodies...)
}

func withOutside(t *testing.T, u *uiTest) *outside {
	t.Helper()
	o, client := standIn(t)
	u.s.sender = &notify.Sender{Client: client}
	return o
}

// standIn starts the stand-in and returns a client that reaches it
// whatever host is asked for.
func standIn(t *testing.T) (*outside, *http.Client) {
	t.Helper()
	o := &outside{}
	n := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		o.mu.Lock()
		o.paths, o.bodies = append(o.paths, r.URL.Path), append(o.bodies, string(data))
		n++
		ticket := n
		o.mu.Unlock()
		switch {
		case o.fail.Load():
			http.Error(w, "no", http.StatusUnauthorized)
		case r.URL.Path == "/rest/api/2/issue":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"key":"SEC-`+string(rune('0'+ticket))+`"}`)
		default:
			io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return o, client
}

// more makes the stand-in scan find a second thing to fix now, and a
// credential, the next time it runs.
var more atomic.Bool

func changing(_ context.Context, _ []string, log io.Writer, done func(*plain.Report) error) error {
	r := uiReport()
	if more.Load() {
		r.Fixes = append(r.Fixes, plain.Fix{Rank: 3, Title: "Update glibc.", Label: "Fix now", Bucket: plain.FixNow, Closes: 2, Vulns: []string{"CVE-2026-0007", "CVE-2026-0008"}})
		r.Left = []plain.LeftBehind{{Target: r.Scope, Credentials: []plain.Left{{What: "an AWS access key", Where: "/app/.env", Sure: true}}}}
	}
	return done(r)
}

const slackBody = `{"name":"security","kind":"slack","secret":"https://example.com/services/T0/B0/hidden-part","on_urgent":true,"on_new":true}`

func TestAnAlertGoesOutWhenAScanFindsSomethingToFixNow(t *testing.T) {
	more.Store(false)
	u := startUI(t, t.TempDir(), changing)
	u.signIn()
	o := withOutside(t, u)

	if code, body := u.do("POST", "/api/alerts", slackBody, nil); code != 200 {
		t.Fatalf("adding: %d %s", code, body)
	}
	// The address is the credential. It is kept in a private file, and
	// the page is told the host and nothing more.
	secret := filepath.Join(u.s.opt.dir, "secrets", "alert-security")
	if st, err := os.Stat(secret); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("secret file: %v %v", st, err)
	}
	_, list := u.do("GET", "/api/alerts", "", nil)
	if strings.Contains(list, "hidden-part") || strings.Contains(list, "secrets") || !strings.Contains(list, `"host":"example.com"`) {
		t.Errorf("the list of places gives away more than the host: %s", list)
	}

	id := u.scan("registry.example/shop/web:1.0")
	u.s.sending.Wait()
	paths, bodies := o.got()
	if len(paths) != 1 || paths[0] != "/services/T0/B0/hidden-part" {
		t.Fatalf("sent to %v", paths)
	}
	var msg struct{ Text string }
	_ = json.Unmarshal([]byte(bodies[0]), &msg)
	for _, must := range []string{"Krino: registry.example/shop/web:1.0: 1 thing needs someone now", "• Update openssl-libs. (closes 1)", "/scan/" + id + "/|Open the report>"} {
		if !strings.Contains(msg.Text, must) {
			t.Errorf("the message %q is missing %q", msg.Text, must)
		}
	}
	if strings.Contains(msg.Text, "routine") || strings.Contains(msg.Text, "own library") {
		t.Errorf("the message carries what is not urgent: %q", msg.Text)
	}
	if !recorded(u.activity(), u.s.user, "sent an alert", "ok") && !recorded(u.activity(), "", "sent an alert", "ok") {
		t.Errorf("sending was not recorded: %+v", u.activity())
	}

	// A test says so, and a failure says what kind without the address.
	if code, body := u.do("POST", "/api/alerts/security/test", `{}`, nil); code != 200 || !strings.Contains(body, "A message arrived") {
		t.Errorf("test: %d %s", code, body)
	}
	o.fail.Store(true)
	code, body := u.do("POST", "/api/alerts/security/test", `{}`, nil)
	if code != 502 || !strings.Contains(body, "it answered 401") || strings.Contains(body, "hidden-part") {
		t.Errorf("a failed test: %d %s", code, body)
	}
	if _, list := u.do("GET", "/api/alerts", "", nil); !strings.Contains(list, `"last_error":"It answered 401."`) {
		t.Errorf("the failure is not shown: %s", list)
	}

	if code, _ := u.do("POST", "/api/alerts/security/remove", `{}`, nil); code != 200 {
		t.Fatalf("removing: %d", code)
	}
	if _, err := os.Stat(secret); !os.IsNotExist(err) {
		t.Error("removing a place left its address on disk")
	}
}

func TestWhereAlertsMayNotBeSent(t *testing.T) {
	u := startUI(t, t.TempDir(), instant)
	u.signIn()
	for what, body := range map[string]string{
		"this machine":            `{"name":"a","kind":"slack","secret":"https://127.0.0.1:8443/hook","on_urgent":true}`,
		"this machine, by name":   `{"name":"a","kind":"webhook","secret":"https://localhost/hook","on_urgent":true}`,
		"the cloud's own address": `{"name":"a","kind":"webhook","secret":"https://169.254.169.254/latest/meta-data/","on_urgent":true}`,
		"plain http":              `{"name":"a","kind":"teams","secret":"http://example.com/hook","on_urgent":true}`,
		"jira on this machine":    `{"name":"a","kind":"jira","address":"https://[::1]","project":"SEC","secret":"tok"}`,
		"a name that is a path":   `{"name":"../x","kind":"slack","secret":"https://example.com/hook","on_urgent":true}`,
		"never used":              `{"name":"a","kind":"slack","secret":"https://example.com/hook"}`,
	} {
		if code, out := u.do("POST", "/api/alerts", body, nil); code != 400 {
			t.Errorf("%s: %d %s", what, code, out)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(u.s.opt.dir, "secrets")); len(entries) != 0 {
		t.Errorf("a refused place left a secret behind: %v", entries)
	}
}

func TestATicketIsOpenedOnceForEachFix(t *testing.T) {
	more.Store(false)
	u := startUI(t, t.TempDir(), changing)
	u.signIn()
	o := withOutside(t, u)
	if code, body := u.do("POST", "/api/alerts", `{"name":"jira","kind":"jira","address":"https://example.com","project":"SEC","user":"bot@corp.example","secret":"token"}`, nil); code != 200 {
		t.Fatalf("adding: %d %s", code, body)
	}
	u.scan("registry.example/shop/web:1.0")
	u.s.sending.Wait()
	paths, bodies := o.got()
	if len(paths) != 1 || paths[0] != "/rest/api/2/issue" {
		t.Fatalf("after the first scan: %v", paths)
	}
	for _, must := range []string{`"summary":"Update openssl-libs. · "`, `"key":"SEC"`, `What to do: Update openssl-libs.`, `CVE-2026-0001`, `Opened by Krino`} {
		if !strings.Contains(bodies[0], must) {
			t.Errorf("the ticket %s is missing %s", bodies[0], must)
		}
	}
	// The same thing found again opens nothing. A new thing opens one.
	u.scan("registry.example/shop/web:1.0")
	u.s.sending.Wait()
	if paths, _ := o.got(); len(paths) != 1 {
		t.Fatalf("the same fix was ticketed twice: %v", paths)
	}
	more.Store(true)
	u.scan("registry.example/shop/web:1.1")
	u.s.sending.Wait()
	paths, bodies = o.got()
	if len(paths) != 3 || !strings.Contains(bodies[1], "Update glibc.") {
		t.Fatalf("after something new: %d tickets", len(paths))
	}
	// A credential left in the image is work for someone too.
	if !strings.Contains(bodies[2], `"summary":"Replace an AWS access key found in /app/.env`) {
		t.Errorf("the credential's ticket = %s", bodies[2])
	}
	_, list := u.do("GET", "/api/alerts", "", nil)
	if !strings.Contains(list, `"ref":"SEC-1"`) || !strings.Contains(list, `"link":"https://example.com/browse/SEC-2"`) {
		t.Errorf("the tickets opened are not listed: %s", list)
	}
	if !recorded(u.activity(), u.s.user, "opened a ticket", "ok") && !recorded(u.activity(), "", "opened a ticket", "ok") {
		t.Error("opening a ticket was not recorded")
	}
}

func repeatsOf(t *testing.T, u *uiTest) []struct {
	ID, Target, Every, Stopped, By string
	CanStop                        bool `json:"can_stop"`
} {
	t.Helper()
	var out struct {
		Repeats []struct {
			ID, Target, Every, Stopped, By string
			CanStop                        bool `json:"can_stop"`
		}
	}
	code, body := u.do("GET", "/api/repeats", "", nil)
	if code != 200 || json.Unmarshal([]byte(body), &out) != nil {
		t.Fatalf("repeats: %d %s", code, body)
	}
	if strings.Contains(body, "seen") || strings.Contains(body, "groups") {
		t.Errorf("the list carries what the page has no use for: %s", body)
	}
	return out.Repeats
}

// due makes every repeating scan due and starts those that are.
func due(u *uiTest) {
	u.s.repeats.mu.Lock()
	for i := range u.s.repeats.list {
		u.s.repeats.list[i].Next = time.Now().UTC().Add(-time.Minute)
	}
	u.s.repeats.mu.Unlock()
	u.s.startDue(time.Now().UTC())
}

func (u *uiTest) latest() uiScan {
	u.t.Helper()
	for range 200 {
		_, body := u.do("GET", "/api/state", "", nil)
		var st struct{ Scans []uiScan }
		_ = json.Unmarshal([]byte(body), &st)
		busy := false
		for _, sc := range st.Scans {
			busy = busy || sc.State == "queued" || sc.State == "running"
		}
		if len(st.Scans) > 0 && !busy {
			return st.Scans[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	u.t.Fatal("the scans never finished")
	return uiScan{}
}

// A scan that repeats says something the first time, and after that only
// when something is new.
func TestARepeatingScanSpeaksOnlyWhenSomethingIsNew(t *testing.T) {
	more.Store(false)
	u := startUI(t, t.TempDir(), changing)
	u.signIn()
	o := withOutside(t, u)
	if code, body := u.do("POST", "/api/alerts", slackBody, nil); code != 200 {
		t.Fatalf("adding: %d %s", code, body)
	}
	code, body := u.do("POST", "/api/repeats", `{"kind":"image","target":"registry.example/shop/web:1.0","every":"day"}`, nil)
	if code != 202 {
		t.Fatalf("setting it to repeat: %d %s", code, body)
	}
	first := u.latest()
	u.s.sending.Wait()
	if first.Repeat == "" || first.Compared || first.New != 0 {
		t.Errorf("the first check = %+v", first)
	}
	if _, bodies := o.got(); len(bodies) != 1 || !strings.Contains(bodies[0], "1 thing needs someone now") {
		t.Fatalf("after the first check: %v", bodies)
	}
	if r := repeatsOf(t, u); len(r) != 1 || r[0].Every != "day" || !r[0].CanStop {
		t.Fatalf("repeats = %+v", r)
	}
	// The same again is a conflict, not a second schedule.
	if code, _ := u.do("POST", "/api/repeats", `{"kind":"image","target":"registry.example/shop/web:1.0","every":"week"}`, nil); code != 409 {
		t.Errorf("a second schedule for the same image: %d", code)
	}

	// A day later nothing has changed: nothing is said.
	due(u)
	second := u.latest()
	u.s.sending.Wait()
	if second.ID == first.ID || !second.Compared || second.New != 0 {
		t.Errorf("the second check = %+v", second)
	}
	if _, bodies := o.got(); len(bodies) != 1 {
		t.Fatalf("the same thing was said twice: %v", bodies)
	}

	// Then something new turns up.
	more.Store(true)
	due(u)
	third := u.latest()
	u.s.sending.Wait()
	if third.New != 2 || !third.Compared {
		t.Errorf("the third check = %+v", third)
	}
	_, bodies := o.got()
	if len(bodies) != 2 {
		t.Fatalf("something new was not said: %d messages", len(bodies))
	}
	for _, must := range []string{"2 new things need someone since the last check", "Update glibc.", "Replace an AWS access key found in /app/.env"} {
		if !strings.Contains(bodies[1], must) {
			t.Errorf("the message %s is missing %q", bodies[1], must)
		}
	}
	if strings.Contains(bodies[1], "openssl") {
		t.Errorf("what was already known was said again: %s", bodies[1])
	}

	// It survives the console being stopped and started.
	if again := loadRepeats(filepath.Join(u.s.opt.dir, "repeats.json")); len(again.list) != 1 || !again.list[0].Checked || len(again.list[0].Seen) != 3 {
		t.Errorf("kept = %+v", again.list)
	}
	if code, _ := u.do("POST", "/api/repeats/"+repeatsOf(t, u)[0].ID+"/remove", `{}`, nil); code != 200 {
		t.Errorf("stopping: %d", code)
	}
	if r := repeatsOf(t, u); len(r) != 0 {
		t.Errorf("after stopping: %+v", r)
	}
}

// A repeating scan runs for as long as whoever set it up could still start
// it themselves, and only they or someone who may cancel other people's
// scans can stop it.
func TestARepeatingScanBelongsToWhoeverSetItUp(t *testing.T) {
	u := startShared(t, nil)
	ada, sam, eve := u.as("ada", adaPass), u.as("sam", samPass), u.as("eve", evePass)
	set := `{"kind":"image","target":"registry.example/shop/api:2","every":"week"}`
	if code, _ := eve.do("POST", "/api/repeats", set, nil); code != 403 {
		t.Errorf("an auditor set a scan to repeat: %d", code)
	}
	if code, _ := eve.do("GET", "/api/repeats", "", nil); code != 403 {
		t.Errorf("an auditor listed repeating scans: %d", code)
	}
	if code, body := sam.do("POST", "/api/repeats", set, nil); code != 202 {
		t.Fatalf("sam: %d %s", code, body)
	}
	sam.latest()
	// Alerts are an integration: not for someone who only scans.
	if code, _ := sam.do("POST", "/api/alerts", slackBody, nil); code != 403 {
		t.Errorf("a user added a place for alerts: %d", code)
	}
	if code, _ := sam.do("GET", "/api/alerts", "", nil); code != 403 {
		t.Errorf("a user listed the places alerts go: %d", code)
	}

	mine, hers := repeatsOf(t, sam), repeatsOf(t, ada)
	if len(mine) != 1 || !mine[0].CanStop || mine[0].By != "sam" || !hers[0].CanStop {
		t.Fatalf("sam sees %+v, ada sees %+v", mine, hers)
	}

	// Sam's account is turned off. The scan stops, and says why.
	if err := u.s.acc.SetDisabled("sam", true); err != nil {
		t.Fatal(err)
	}
	before := len(ada.stateScans())
	due(u)
	if got := repeatsOf(t, ada); len(got) != 1 || !strings.Contains(got[0].Stopped, "sam may no longer start this scan") {
		t.Fatalf("after sam was turned off: %+v", got)
	}
	if after := len(ada.stateScans()); after != before {
		t.Errorf("a scan ran for someone who may no longer start one")
	}
	if !recorded(u.activity(), "sam", "started a scan", "refused") {
		t.Error("the refusal was not recorded")
	}
	if code, _ := ada.do("POST", "/api/repeats/"+hers[0].ID+"/remove", `{}`, nil); code != 200 {
		t.Errorf("an administrator could not remove it: %d", code)
	}
}

func (u *uiTest) stateScans() []uiScan {
	_, body := u.do("GET", "/api/state", "", nil)
	var st struct{ Scans []uiScan }
	_ = json.Unmarshal([]byte(body), &st)
	return st.Scans
}

var _ = access.Scan
