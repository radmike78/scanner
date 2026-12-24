package notify

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// far is a stand-in for the services alerts go to. It keeps what it was
// sent, and answers as each of them does.
type far struct {
	srv    *httptest.Server
	paths  []string
	bodies []map[string]any
	auth   []string
	status int
}

func other(t *testing.T) (*far, *Sender) {
	t.Helper()
	f := &far{status: http.StatusOK}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &body)
		f.paths, f.bodies, f.auth = append(f.paths, r.URL.Path), append(f.bodies, body), append(f.auth, r.Header.Get("Authorization"))
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch {
		case f.status != http.StatusOK:
			http.Error(w, "no", f.status)
		case r.URL.Path == "/rest/api/2/issue":
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"id":"10042","key":"SEC-42","self":"x"}`)
		case strings.HasPrefix(r.URL.Path, "/api/now/table/"):
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"result":{"number":"INC0010042","sys_id":"9d385017c611228701d22104cc95c371"}}`)
		case r.URL.Path == "/elsewhere":
			http.Redirect(w, r, "/hook", http.StatusFound)
		default:
			io.WriteString(w, "ok")
		}
	}))
	t.Cleanup(f.srv.Close)
	client := f.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return f, &Sender{Client: client}
}

var message = Message{
	Title: "registry.example/shop/web:1.0: 2 to fix now",
	Lines: []string{"Update openssl to 3.0.7-9.el9 or later (closes 4, due 24 Mar 2027)", "Replace <the> AWS access key & rebuild"},
	Link:  "https://krino.corp.example/scan/0123456789abcdef/",
}

func TestMessagesGoOutInEachServicesOwnForm(t *testing.T) {
	f, s := other(t)
	hook := f.srv.URL + "/hook"
	for _, k := range []Kind{Slack, Teams, Webhook} {
		if err := s.Send(t.Context(), Destination{Kind: k}, hook, message); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
	slack, _ := f.bodies[0]["text"].(string)
	for _, must := range []string{"*registry.example/shop/web:1.0: 2 to fix now*", "\n• Update openssl", "Replace &lt;the&gt; AWS access key &amp; rebuild", "<https://krino.corp.example/scan/0123456789abcdef/|Open the report>"} {
		if !strings.Contains(slack, must) {
			t.Errorf("Slack text %q is missing %q", slack, must)
		}
	}
	teams, _ := json.Marshal(f.bodies[1])
	for _, must := range []string{`"type":"message"`, `"contentType":"application/vnd.microsoft.card.adaptive"`, `"type":"AdaptiveCard"`, `"text":"registry.example/shop/web:1.0: 2 to fix now"`, `"type":"Action.OpenUrl"`} {
		if !strings.Contains(string(teams), must) {
			t.Errorf("Teams card %s is missing %s", teams, must)
		}
	}
	if w := f.bodies[2]; w["source"] != "krino" || w["title"] != message.Title || w["link"] != message.Link || w["sent_at"] == nil || len(w["lines"].([]any)) != 2 {
		t.Errorf("webhook = %v", w)
	}
	if err := s.Send(t.Context(), Destination{Kind: Jira}, hook, message); err == nil {
		t.Error("a message was sent to a ticket system")
	}
}

func TestTicketsAreOpenedAndTheirNumberComesBack(t *testing.T) {
	f, s := other(t)
	item := Item{Key: "k", Title: "Update openssl to 3.0.7-9.el9 or later", Body: "Why: it is being attacked.\nWhere: registry.example/shop/web", Due: time.Date(2027, 3, 24, 0, 0, 0, 0, time.UTC)}

	jira := Destination{Kind: Jira, Address: f.srv.URL, Project: "SEC", IssueType: "Task", User: "bot@corp.example"}
	ref, link, err := s.Open(t.Context(), jira, "token-value", item)
	if err != nil || ref != "SEC-42" || link != f.srv.URL+"/browse/SEC-42" {
		t.Fatalf("jira: %q %q %v", ref, link, err)
	}
	fields := f.bodies[0]["fields"].(map[string]any)
	if fields["summary"] != item.Title || fields["duedate"] != "2027-03-24" || fields["project"].(map[string]any)["key"] != "SEC" || fields["issuetype"].(map[string]any)["name"] != "Task" {
		t.Errorf("jira fields = %v", fields)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("bot@corp.example:token-value")); f.auth[0] != want {
		t.Errorf("jira auth = %q", f.auth[0])
	}
	// With no name to sign in as, the secret is a personal access token.
	jira.User = ""
	if _, _, err := s.Open(t.Context(), jira, "pat-value", item); err != nil || f.auth[1] != "Bearer pat-value" {
		t.Errorf("jira with a token: %v %q", err, f.auth[1])
	}

	now := Destination{Kind: ServiceNow, Address: f.srv.URL, Table: "incident", User: "krino"}
	ref, link, err = s.Open(t.Context(), now, "pw", item)
	if err != nil || ref != "INC0010042" || !strings.Contains(link, "/nav_to.do?uri=incident.do%3Fsys_id%3D9d385017c611228701d22104cc95c371") {
		t.Fatalf("servicenow: %q %q %v", ref, link, err)
	}
	if f.paths[2] != "/api/now/table/incident" || f.bodies[2]["short_description"] != item.Title {
		t.Errorf("servicenow = %s %v", f.paths[2], f.bodies[2])
	}
}

// What comes back when something goes wrong never names the address,
// which for a webhook is the credential.
func TestAFailureDoesNotGiveTheAddressAway(t *testing.T) {
	f, s := other(t)
	f.status = http.StatusForbidden
	err := s.Send(t.Context(), Destination{Kind: Slack}, f.srv.URL+"/services/T000/B000/secretpart", message)
	if err == nil || err.Error() != "it answered 403" {
		t.Errorf("refused: %v", err)
	}
	f.status = http.StatusOK
	if err := s.Send(t.Context(), Destination{Kind: Slack}, f.srv.URL+"/elsewhere", message); err == nil || err.Error() != "it answered 302" {
		t.Errorf("a redirect was followed or misreported: %v", err)
	}
	f.srv.Close()
	err = s.Send(t.Context(), Destination{Kind: Slack}, f.srv.URL+"/services/T000/B000/secretpart", message)
	if err == nil || strings.Contains(err.Error(), "secretpart") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestWhereKrinoWillNotSend(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "0.0.0.0": true, "169.254.169.254": true, "fe80::1": true, "::ffff:127.0.0.1": true,
		"::ffff:169.254.169.254": true, "224.0.0.1": true, "fd00:ec2::254": true,
		"10.1.2.3": false, "192.168.1.10": false, "172.16.0.5": false, "8.8.8.8": false, "2001:4860:4860::8888": false, "fd12:3456::1": false,
	} {
		if got := forbidden(netip.MustParseAddr(addr)); got != want {
			t.Errorf("forbidden(%s) = %v", addr, got)
		}
	}
	for addr, ok := range map[string]bool{
		"https://hooks.slack.com/services/T0/B0/x": true, "https://jira.corp.example:8443": true, "https://10.2.3.4/hook": true,
		"http://hooks.slack.com/services/T0/B0/x": false, "https://user:pw@example.com/": false, "https://localhost/hook": false,
		"https://app.localhost/hook": false, "https://127.0.0.1:8443/hook": false, "https://169.254.169.254/latest/meta-data": false,
		"https://[::1]/x": false, "ftp://example.com": false, "example.com/hook": false, "": false, "https://example.com/#frag": false,
	} {
		if _, err := CheckAddress(addr); (err == nil) != ok {
			t.Errorf("CheckAddress(%q) = %v", addr, err)
		}
	}
	// The check that counts is the one made on the connection itself: a
	// server on this machine is refused whatever name led to it.
	f, _ := other(t)
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/hook", strings.NewReader("{}"))
	if _, err := direct.RoundTrip(req); !errors.Is(err, errRefused) {
		t.Errorf("a connection to this machine: %v", err)
	}
	if len(f.paths) != 0 {
		t.Error("the request arrived")
	}
}

func TestDestinationsAreCheckedAsTyped(t *testing.T) {
	ok := func(d Destination, secret string) Destination {
		t.Helper()
		if err := d.Check(secret); err != nil {
			t.Fatalf("%+v: %v", d, err)
		}
		return d
	}
	d := ok(Destination{Name: "security-channel", Kind: Slack, OnUrgent: true}, "https://hooks.slack.com/services/T0/B0/secret")
	if d.Host != "hooks.slack.com" || d.Address != "" {
		t.Errorf("the webhook address was kept outside the secret: %+v", d)
	}
	d = ok(Destination{Name: "jira", Kind: Jira, Address: "https://corp.atlassian.net/", Project: "SEC", User: "bot@corp.example", OnNew: true}, "tok")
	if d.Address != "https://corp.atlassian.net" || d.IssueType != "Task" || !d.OnUrgent || d.OnNew {
		t.Errorf("jira = %+v", d)
	}
	d = ok(Destination{Name: "snow", Kind: ServiceNow, Address: "https://corp.service-now.com", User: "krino", OnUrgent: true}, "pw")
	if d.Table != "incident" {
		t.Errorf("servicenow = %+v", d)
	}
	for what, c := range map[string]struct {
		d      Destination
		secret string
	}{
		"no name":                    {Destination{Kind: Slack, OnUrgent: true}, "https://hooks.slack.com/x"},
		"a name with spaces":         {Destination{Name: "Security Channel", Kind: Slack, OnUrgent: true}, "https://hooks.slack.com/x"},
		"never used":                 {Destination{Name: "a", Kind: Slack}, "https://hooks.slack.com/x"},
		"plain http":                 {Destination{Name: "a", Kind: Teams, OnUrgent: true}, "http://corp.webhook.office.com/x"},
		"this machine":               {Destination{Name: "a", Kind: Webhook, OnUrgent: true}, "https://127.0.0.1/x"},
		"jira without a project":     {Destination{Name: "a", Kind: Jira, Address: "https://corp.atlassian.net", OnUrgent: true}, "tok"},
		"jira without a token":       {Destination{Name: "a", Kind: Jira, Address: "https://corp.atlassian.net", Project: "SEC", OnUrgent: true}, ""},
		"servicenow without a user":  {Destination{Name: "a", Kind: ServiceNow, Address: "https://corp.service-now.com", OnUrgent: true}, "pw"},
		"servicenow with a path":     {Destination{Name: "a", Kind: ServiceNow, Address: "https://corp.service-now.com/api", User: "k", OnUrgent: true}, "pw"},
		"a table that is not a name": {Destination{Name: "a", Kind: ServiceNow, Address: "https://corp.service-now.com", User: "k", Table: "incident/../sys_user", OnUrgent: true}, "pw"},
		"an unknown kind":            {Destination{Name: "a", Kind: "pager", OnUrgent: true}, "https://x.example/y"},
	} {
		if err := c.d.Check(c.secret); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

func TestTheStoreKeepsDestinationsAndTheTicketsOpened(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "console", "alerts.json")}
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty: %v %v", list, err)
	}
	a := Destination{Name: "jira", Kind: Jira, Address: "https://corp.atlassian.net", Project: "SEC", OnUrgent: true, Added: time.Now().UTC()}
	if err := s.Put(a); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(a); err == nil {
		t.Error("a second destination with the same name was accepted")
	}
	if _, seen := s.Ticket("jira", "fix-1"); seen {
		t.Error("a ticket that was never opened is remembered")
	}
	if err := s.Remember("jira", "fix-1", Opened{Ref: "SEC-42", At: time.Now().UTC(), Title: "Update openssl"}); err != nil {
		t.Fatal(err)
	}
	if o, seen := s.Ticket("jira", "fix-1"); !seen || o.Ref != "SEC-42" || len(s.Tickets("jira")) != 1 {
		t.Errorf("remembered = %+v %v", o, seen)
	}
	s.Sent("jira", time.Now().UTC(), "it answered 401")
	if list, _ := s.List(); len(list) != 1 || list[0].LastError != "it answered 401" {
		t.Errorf("list = %+v", list)
	}
	if _, err := s.Remove("jira"); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(); len(list) != 0 || len(s.Tickets("jira")) != 0 {
		t.Error("removing a destination left it, or its tickets, behind")
	}
	if _, err := s.Remove("jira"); err == nil {
		t.Error("removing what is not there succeeded")
	}
}
