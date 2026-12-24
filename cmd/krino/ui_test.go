package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/notify"
)

const uiDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// uiReport is a report with one fix a playbook can carry out and one that
// needs a person.
func uiReport() *plain.Report {
	r := chatReport()
	r.Scope = "registry.example/shop/web:1.0"
	r.Headline = r.Scope + ": 2 known vulnerabilities found"
	r.Fixes = []plain.Fix{
		{Rank: 1, Title: "Update openssl-libs.", Label: "Fix now", Bucket: plain.FixNow, Closes: 1, Vulns: []string{"CVE-2026-0001"},
			Patch: &plain.Patch{Image: "registry.example/shop/web:1.0", Digest: uiDigest, OS: "rhel 9.4", Manager: "dnf",
				Packages: []string{"openssl-libs"}, Closes: []string{"CVE-2026-0001"}}},
		{Rank: 2, Title: "Upgrade the application's own library.", Label: "Fix in a routine update", Bucket: plain.Routine, Closes: 1},
	}
	return r
}

// noNetwork refuses every request.
type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("tests do not use the network")
}

type uiTest struct {
	t    *testing.T
	s    *uiServer
	base string
	url  string
	c    *http.Client
	log  *bytes.Buffer
}

// startUI serves the console on a real loopback listener, with the scan
// replaced by one that returns a report at once.
func startUI(t *testing.T, dir string, run func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error) *uiTest {
	t.Helper()
	ln, err := chatListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	// A stand-in for ansible-playbook: it prints what Ansible prints.
	fake := filepath.Join(t.TempDir(), "ansible-playbook")
	script := "#!/bin/sh\ncase \"$*\" in *fail*) ;; esac\n" +
		"echo 'TASK [Build the candidate image] ****'\necho 'changed: [localhost]'\n" +
		"if [ -n \"$KRINO_TEST_FAIL\" ]; then echo 'fatal: [localhost]: FAILED! => {\"changed\": false, \"msg\": \"The update did not fix everything it should have.\"}'; exit 2; fi\n" +
		"echo 'TASK [Say what happened] ****'\necho 'ok: [localhost] => {'\necho '    \"msg\": ['\necho '        \"Fixed image: registry.example/shop/web:1.0-krino-fixed\",'\necho '        \"Closed 1 of the 1 vulnerabilities this fix was for.\",'\necho '        \"Not published. Set krino_push_to to publish it.\"'\necho '    ]'\necho '}'\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	s, url, err := newUIServer(uiOptions{dir: dir, db: t.TempDir(), file: filepath.Join(t.TempDir(), "integrations.json"), ansible: fake, podman: "/usr/bin/true"}, ln, log)
	if err != nil {
		t.Fatal(err)
	}
	if run != nil {
		s.run = run
	}
	// No test sends anything off this machine. The ones that test sending
	// put a stand-in here.
	s.sender = &notify.Sender{Client: &http.Client{Transport: noNetwork{}}}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { s.work(ctx); close(stopped) }()
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	// Nothing is still writing to the scan directory when it is removed.
	t.Cleanup(func() { cancel(); _ = srv.Close(); <-stopped; s.fixing <- struct{}{} })
	jar, _ := cookiejar.New(nil)
	base := "http://" + ln.Addr().String()
	return &uiTest{t: t, s: s, base: base, url: url, c: &http.Client{Jar: jar}, log: log}
}

func (u *uiTest) do(method, path, body string, mut func(*http.Request)) (int, string) {
	u.t.Helper()
	req, err := http.NewRequest(method, u.base+path, strings.NewReader(body))
	if err != nil {
		u.t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", u.base)
		req.Header.Set("X-Krino-Console", "1")
	}
	if mut != nil {
		mut(req)
	}
	res, err := u.c.Do(req)
	if err != nil {
		u.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func (u *uiTest) signIn() {
	u.t.Helper()
	res, err := u.c.Get(u.url)
	if err != nil {
		u.t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Request.URL.RawQuery != "" {
		u.t.Fatalf("opening the printed address gave %d at %s", res.StatusCode, res.Request.URL)
	}
}

func (u *uiTest) wait(id, state string) uiScan {
	u.t.Helper()
	for range 200 {
		_, body := u.do("GET", "/api/state", "", nil)
		var st struct {
			Scans []uiScan `json:"scans"`
		}
		_ = json.Unmarshal([]byte(body), &st)
		for _, sc := range st.Scans {
			if sc.ID == id && sc.State == state {
				return sc
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	u.t.Fatalf("scan %s never became %s", id, state)
	return uiScan{}
}

func instant(_ context.Context, _ []string, log io.Writer, done func(*plain.Report) error) error {
	io.WriteString(log, "reading layers\n")
	return done(uiReport())
}

// The console answers the browser it gave its key to, on this machine, and
// nobody else.
func TestTheConsoleAnswersOnlyWhoeverStartedIt(t *testing.T) {
	u := startUI(t, t.TempDir(), instant)
	// No key, a wrong key, and another site's name for this address.
	for name, mut := range map[string]func(*http.Request){
		"no key":       nil,
		"wrong cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: uiCookie, Value: strings.Repeat("0", 48)}) },
		"wrong host":   func(r *http.Request) { r.Host = "evil.example" },
	} {
		if code, _ := u.do("GET", "/api/state", "", mut); code != 403 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := u.do("GET", "/?t=wrong", "", nil); code != 403 {
		t.Errorf("a wrong key in the address: %d", code)
	}
	u.signIn()
	if code, body := u.do("GET", "/", "", nil); code != 200 || !strings.Contains(body, "What do you want to scan?") {
		t.Errorf("home page: %d", code)
	}
	// Signed in, a request that changes something must still come from the
	// console's own page, as JSON.
	for name, mut := range map[string]func(*http.Request){
		"another site": func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") },
		"no origin":    func(r *http.Request) { r.Header.Del("Origin") },
		"not the page": func(r *http.Request) { r.Header.Del("X-Krino-Console") },
		"a plain form": func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
	} {
		if code, _ := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/web:1.0"}`, mut); code < 400 {
			t.Errorf("%s: accepted with %d", name, code)
		}
	}
	if code, _ := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/web:1.0","args":["--offline"]}`, nil); code != 400 {
		t.Errorf("a request with a field of its own: %d", code)
	}
	if _, err := chatListen("0.0.0.0:0"); err == nil {
		t.Error("the console would listen to other machines")
	}
}

// What is typed into the page is an image name or the name of something an
// administrator connected. It can never become an option.
func TestTheConsoleScansOnlyWhatCanBeNamedSafely(t *testing.T) {
	var got [][]string
	u := startUI(t, t.TempDir(), func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error {
		got = append(got, args)
		return done(uiReport())
	})
	u.signIn()
	for _, bad := range []string{`{"kind":"image","target":"--offline"}`, `{"kind":"image","target":"-x"}`, `{"kind":"image","target":"a b"}`,
		`{"kind":"image","target":""}`, `{"kind":"image","target":"docker-archive:relative.tar"}`, `{"kind":"image","target":"docker-archive:/no/such/file.tar"}`,
		`{"kind":"cluster","target":"nobody-added-this"}`, `{"kind":"registry","target":"--file"}`, `{"kind":"host","target":"x"}`} {
		if code, body := u.do("POST", "/api/scans", bad, nil); code != 400 || !strings.Contains(body, `"error"`) {
			t.Errorf("%s: %d %s", bad, code, body)
		}
	}
	code, body := u.do("POST", "/api/scans", `{"kind":"image","target":" registry.example/shop/web:1.0 "}`, nil)
	var started struct{ ID string }
	if json.Unmarshal([]byte(body), &started); code != 202 || !uiID.MatchString(started.ID) {
		t.Fatalf("starting a scan: %d %s", code, body)
	}
	sc := u.wait(started.ID, "done")
	if len(got) != 1 || got[0][0] != "registry.example/shop/web:1.0" || strings.Join(got[0][1:3], " ") != "--report " {
		t.Errorf("the scan was run with %q", got)
	}
	if sc.Headline != "2 known vulnerabilities found" || sc.FixNow != 1 || sc.Playbooks[1] == "" || sc.Playbooks[2] != "" {
		t.Errorf("scan = %+v", sc)
	}
}

// A finished scan opens as the explained report, with a button on the fix
// Krino can carry out, and the fix runs only when asked.
func TestAFixRunsWhenAskedAndSaysWhatHappened(t *testing.T) {
	dir := t.TempDir()
	u := startUI(t, dir, instant)
	u.signIn()
	_, body := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/web:1.0"}`, nil)
	var started struct{ ID string }
	json.Unmarshal([]byte(body), &started)
	done := u.wait(started.ID, "done")

	code, page := u.do("GET", "/scan/"+started.ID+"/", "", nil)
	if code != 200 {
		t.Fatalf("report: %d", code)
	}
	for _, must := range []string{`data-fixstart="1"`, "Fix this now", `id="fixask"`, "It does not use root", "It publishes nothing and deploys nothing", "← All scans"} {
		if !strings.Contains(page, must) {
			t.Errorf("the report is missing %q", must)
		}
	}
	if strings.Contains(page, `data-fixstart="2"`) {
		t.Error("a fix that needs a person has a button")
	}
	// The playbook is on disk, private, and nothing has run it.
	book := filepath.Join(dir, started.ID, "fixes", done.Playbooks[1])
	if info, err := os.Stat(book); err != nil || info.Mode().Perm() != 0o600 {
		entries, _ := os.ReadDir(filepath.Join(dir, started.ID, "fixes"))
		t.Fatalf("playbook: %v %v", err, entries)
	}
	if code, body := u.do("GET", "/scan/"+started.ID+"/fixes", "", nil); code != 200 || strings.TrimSpace(body) != "{}" {
		t.Errorf("fixes before any was asked for: %d %s", code, body)
	}

	for _, bad := range []string{`{"rank":2}`, `{"rank":99}`, `{"rank":"1"}`, `{"rank":1,"file":"/etc/passwd"}`} {
		if code, _ := u.do("POST", "/scan/"+started.ID+"/fix", bad, nil); code < 400 {
			t.Errorf("%s was accepted", bad)
		}
	}
	if code, _ := u.do("POST", "/scan/0000000000000000/fix", `{"rank":1}`, nil); code != 404 {
		t.Errorf("a fix for a scan that is not there: %d", code)
	}

	fixed := func() fixRun {
		t.Helper()
		if code, body := u.do("POST", "/scan/"+started.ID+"/fix", `{"rank":1}`, nil); code != 202 {
			t.Fatalf("starting the fix: %d %s", code, body)
		}
		for range 200 {
			_, body := u.do("GET", "/scan/"+started.ID+"/fix/1", "", nil)
			var f fixRun
			if json.Unmarshal([]byte(body), &f); f.State != "" && f.State != "running" {
				return f
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("the fix never ended")
		return fixRun{}
	}
	f := fixed()
	if f.State != "done" || len(f.Summary) != 3 || f.Summary[1] != "Closed 1 of the 1 vulnerabilities this fix was for." || f.Summary[2] != "Not published." || !strings.Contains(f.Log, "TASK [Build the candidate image]") {
		t.Errorf("fix = %+v", f)
	}
	t.Setenv("KRINO_TEST_FAIL", "1")
	f = fixed()
	if f.State != "failed" || f.Error != "The update did not fix everything it should have." || len(f.Summary) != 0 {
		t.Errorf("failed fix = %+v", f)
	}

	// The scan is still there the next time the console starts, and its
	// report opens as it was saved.
	again := startUI(t, dir, instant)
	again.signIn()
	_, body = again.do("GET", "/api/state", "", nil)
	if !strings.Contains(body, started.ID) || !strings.Contains(body, `"state":"done"`) {
		t.Errorf("after a restart: %s", body)
	}
	if code, page := again.do("GET", "/scan/"+started.ID+"/", "", nil); code != 200 || !strings.Contains(page, `data-fixstart="1"`) {
		t.Errorf("saved report after a restart: %d", code)
	}
}

// A scan that fails says why, and one that is cancelled stops.
func TestAScanThatFailsOrIsCancelledSaysSo(t *testing.T) {
	started := make(chan struct{}, 4)
	u := startUI(t, t.TempDir(), func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error {
		if args[0] == "registry.example/slow:1" {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
		return errors.New("the registry refused the request")
	})
	u.signIn()
	id := func(body string) string {
		var v struct{ ID string }
		json.Unmarshal([]byte(body), &v)
		return v.ID
	}
	_, body := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/broken:1"}`, nil)
	if sc := u.wait(id(body), "failed"); sc.Error != "The registry refused the request" {
		t.Errorf("failed scan = %+v", sc)
	}
	if code, _ := u.do("GET", "/scan/"+id(body)+"/", "", nil); code != 200 {
		t.Errorf("opening a failed scan should lead back to the list: %d", code)
	}
	_, body = u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/slow:1"}`, nil)
	<-started
	if code, _ := u.do("POST", "/api/scans/"+id(body)+"/cancel", `{}`, nil); code != 200 {
		t.Errorf("cancel: %d", code)
	}
	if sc := u.wait(id(body), "failed"); sc.Error != "Cancelled." {
		t.Errorf("cancelled scan = %+v", sc)
	}
}

func TestTheConsoleDoesNotStartAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only meaningful as root")
	}
	if err := uiCmd(nil); err == nil || !strings.Contains(err.Error(), "does not run as root") {
		t.Errorf("as root: %v", err)
	}
}
