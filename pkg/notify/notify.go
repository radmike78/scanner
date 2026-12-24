// Package notify tells people about what a scan found, where they already
// work: a message in Slack or Microsoft Teams, a ticket in Jira or
// ServiceNow, or a JSON document posted to an address of their choosing.
//
// Everything here leaves the machine Krino runs on, to an address an
// administrator typed in. Two things follow from that. What is sent is kept
// short and is only what the administrator would see in the report's first
// lines. And the address is not trusted: connections go over HTTPS only,
// follow no redirect, and are refused when they would land on this machine
// or on a link-local address, which is where cloud platforms keep the
// credentials of the machine itself.
package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Kind is where a destination sends.
type Kind string

const (
	Slack      Kind = "slack"
	Teams      Kind = "teams"
	Webhook    Kind = "webhook"
	Jira       Kind = "jira"
	ServiceNow Kind = "servicenow"
)

// Ticket reports whether a kind opens tickets, as opposed to posting
// messages.
func (k Kind) Ticket() bool { return k == Jira || k == ServiceNow }

// Label names a kind for a person.
func (k Kind) Label() string {
	switch k {
	case Slack:
		return "Slack"
	case Teams:
		return "Microsoft Teams"
	case Jira:
		return "Jira"
	case ServiceNow:
		return "ServiceNow"
	case Webhook:
		return "Webhook"
	}
	return string(k)
}

// Destination is one place alerts or tickets go.
type Destination struct {
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
	// Address is where Jira or ServiceNow is. For Slack, Teams and a
	// webhook the address is itself the credential, so it is kept as the
	// secret and only its host is recorded here, in Host.
	Address string `json:"address,omitempty"`
	Host    string `json:"host,omitempty"`
	// Project and IssueType say where a Jira ticket goes; Table says which
	// ServiceNow table.
	Project   string `json:"project,omitempty"`
	IssueType string `json:"issue_type,omitempty"`
	Table     string `json:"table,omitempty"`
	// User is who Krino signs in to Jira or ServiceNow as. Empty for Jira
	// means the secret is a personal access token.
	User string `json:"user,omitempty"`
	// SecretFile is the file that holds the webhook address, the token or
	// the password. Never the value.
	SecretFile string `json:"secret_file,omitempty"`

	// OnUrgent sends when a scan finds something to fix now. OnNew sends
	// when a repeating scan finds something that was not there last time.
	OnUrgent bool `json:"on_urgent"`
	OnNew    bool `json:"on_new"`

	By    string    `json:"added_by,omitempty"`
	Added time.Time `json:"added"`
	// LastSent and LastError say how the most recent attempt went.
	LastSent  time.Time `json:"last_sent,omitzero"`
	LastError string    `json:"last_error,omitempty"`
}

var (
	nameForm    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	projectForm = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,19}$`)
	tableForm   = regexp.MustCompile(`^[a-z][a-z0-9_]{1,79}$`)
)

// Check says what is wrong with a destination as an administrator typed
// it, or returns nil. secret is the webhook address, token or password.
func (d *Destination) Check(secret string) error {
	if !nameForm.MatchString(d.Name) {
		return errors.New("give it a short name in lower-case letters, digits and dashes")
	}
	switch d.Kind {
	case Slack, Teams, Webhook:
		if !d.OnUrgent && !d.OnNew {
			return errors.New("choose when it should be used")
		}
		u, err := CheckAddress(secret)
		if err != nil {
			return err
		}
		d.Address, d.Host, d.Project, d.IssueType, d.Table, d.User = "", u.Host, "", "", "", ""
	case Jira, ServiceNow:
		u, err := CheckAddress(d.Address)
		if err != nil {
			return err
		}
		if u.RawQuery != "" || strings.Trim(u.Path, "/") != "" && d.Kind == ServiceNow {
			return errors.New("give the address of the site itself, with nothing after it")
		}
		d.Address, d.Host = strings.TrimRight(u.String(), "/"), u.Host
		if secret == "" {
			return errors.New("it needs a token or password to sign in with")
		}
		if d.Kind == Jira {
			if !projectForm.MatchString(d.Project) {
				return errors.New("give the Jira project's key, such as SEC")
			}
			if d.IssueType == "" {
				d.IssueType = "Task"
			}
			if len(d.IssueType) > 40 || strings.ContainsAny(d.IssueType, "\"\\\n") {
				return errors.New("that is not the name of a kind of Jira issue")
			}
			d.Table = ""
		} else {
			if d.Table == "" {
				d.Table = "incident"
			}
			if !tableForm.MatchString(d.Table) {
				return errors.New("that is not the name of a ServiceNow table")
			}
			if d.User == "" {
				return errors.New("give the name Krino signs in to ServiceNow with")
			}
			d.Project, d.IssueType = "", ""
		}
		if len(d.User) > 120 || strings.ContainsAny(d.User, ":\n") {
			return errors.New("that is not a name to sign in with")
		}
		// A ticket is opened once for each fix. "New since last time"
		// is what that already means.
		d.OnUrgent, d.OnNew = true, false
	default:
		return errors.New("choose Slack, Microsoft Teams, Jira, ServiceNow or a webhook")
	}
	if len(secret) > 4096 || strings.ContainsAny(secret, "\r\n") {
		return errors.New("that is not a usable address, token or password")
	}
	return nil
}

// CheckAddress accepts an address Krino is willing to send to.
func CheckAddress(raw string) (*url.URL, error) { return checkAddress(raw, false) }

// checkAddress is CheckAddress, with local set by tests that stand a
// server up on this machine.
func checkAddress(raw string, local bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, errors.New("give a full address, starting with https://")
	}
	if u.Scheme != "https" {
		return nil, errors.New("the address has to start with https://")
	}
	if u.User != nil || u.Fragment != "" {
		return nil, errors.New("the address must not carry a name, a password or a # part")
	}
	if local {
		return u, nil
	}
	if host := u.Hostname(); host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil, errors.New("the address is this machine, which Krino does not send to")
	} else if ip, err := netip.ParseAddr(host); err == nil && forbidden(ip) {
		return nil, errors.New("Krino does not send to that address")
	}
	return u, nil
}

// forbidden reports whether an address is one no alert has a reason to go
// to: this machine, a link-local address (where cloud platforms serve the
// machine's own credentials), or something that is not one host.
//
// Private addresses are allowed on purpose. Jira, ServiceNow and chat
// servers run inside an organisation's network as often as outside it.
func forbidden(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || awsMetadataV6.Contains(ip)
}

var awsMetadataV6 = netip.MustParsePrefix("fd00:ec2::/32")

// Message is what is said about one scan.
type Message struct {
	// Title is the one line that matters: what was scanned and what was
	// found.
	Title string `json:"title"`
	// Lines are the most urgent things to do, a few of them.
	Lines []string `json:"lines,omitempty"`
	// Link opens the report in the console.
	Link string `json:"link,omitempty"`
}

// Item is one fix, for a ticket.
type Item struct {
	// Key is the same for the same fix on the same software every time it
	// is found, so that a ticket is opened once.
	Key   string
	Title string
	Body  string
	Due   time.Time
}

// Sender sends. The zero value is ready to use.
type Sender struct {
	// Client replaces the guarded client. It is for tests, which talk to
	// a server on this machine.
	Client *http.Client
}

const (
	sendTimeout = 20 * time.Second
	replyMax    = 64 << 10
)

// errRefused is what a connection to a forbidden address fails with.
var errRefused = errors.New("Krino does not send to that address")

func (s *Sender) client() *http.Client {
	if s != nil && s.Client != nil {
		return s.Client
	}
	return guarded
}

// direct is how Krino connects when no proxy stands in between. The check
// is made on the address the connection is really made to, after the name
// has been looked up, so that a name which answers with one address when
// checked and another when used gains nothing.
var direct = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || forbidden(ap.Addr()) {
			return errRefused
		}
		return nil
	}}).DialContext
	return t
}()

// guarded is the client every real send goes through.
var guarded = func() *http.Client {
	proxied := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{
		Timeout:       sendTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			// Through a proxy the connection Krino makes is to the proxy,
			// and the proxy decides what can be reached. The name is still
			// looked up here first, so that the plainest mistakes and
			// tricks are turned down before anything is sent.
			if p, err := http.ProxyFromEnvironment(r); err == nil && p != nil {
				if resolves(r.Context(), r.URL.Hostname()) {
					return nil, errRefused
				}
				return proxied.RoundTrip(r)
			}
			return direct.RoundTrip(r)
		}),
	}
}()

// resolves reports whether a name leads to a forbidden address.
func resolves(ctx context.Context, host string) bool {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return false // the proxy may know names this machine does not
	}
	for _, ip := range ips {
		if forbidden(ip) {
			return true
		}
	}
	return false
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// post sends one JSON document and returns the reply, when it was a
// success.
func (s *Sender) post(ctx context.Context, address string, body any, auth string) ([]byte, error) {
	u, err := checkAddress(address, s != nil && s.Client != nil)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("that address cannot be used")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "krino")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		// The error from the network names the address, which for a
		// webhook is the credential. Say what kind of failure it was.
		switch {
		case errors.Is(err, errRefused):
			return nil, errRefused
		case errors.Is(err, context.DeadlineExceeded):
			return nil, errors.New("it did not answer in time")
		}
		return nil, errors.New("it could not be reached")
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, replyMax))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("it answered %d", resp.StatusCode)
	}
	return reply, nil
}

// Send posts a message to Slack, Teams or a webhook. secret is the
// address.
func (s *Sender) Send(ctx context.Context, d Destination, secret string, m Message) error {
	var body any
	switch d.Kind {
	case Slack:
		body = map[string]string{"text": slackText(m)}
	case Teams:
		body = teamsCard(m)
	case Webhook:
		body = struct {
			Source string `json:"source"`
			Message
			Sent time.Time `json:"sent_at"`
		}{"krino", m, time.Now().UTC().Truncate(time.Second)}
	default:
		return errors.New("that kind of destination takes tickets, not messages")
	}
	_, err := s.post(ctx, secret, body, "")
	return err
}

func slackText(m Message) string {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	var b strings.Builder
	b.WriteString("*" + esc.Replace(m.Title) + "*")
	for _, l := range m.Lines {
		b.WriteString("\n• " + esc.Replace(l))
	}
	if m.Link != "" {
		b.WriteString("\n<" + m.Link + "|Open the report>")
	}
	return b.String()
}

// teamsCard is an Adaptive Card in the envelope a Teams workflow webhook
// takes.
func teamsCard(m Message) any {
	type block = map[string]any
	body := []block{{"type": "TextBlock", "text": m.Title, "weight": "Bolder", "wrap": true}}
	for _, l := range m.Lines {
		body = append(body, block{"type": "TextBlock", "text": "- " + l, "wrap": true, "spacing": "Small"})
	}
	card := block{"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4", "body": body}
	if m.Link != "" {
		card["actions"] = []block{{"type": "Action.OpenUrl", "title": "Open the report", "url": m.Link}}
	}
	return block{"type": "message", "attachments": []block{{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
}

// Open opens one ticket in Jira or ServiceNow and returns its number and,
// when it can be worked out, where to read it.
func (s *Sender) Open(ctx context.Context, d Destination, secret string, it Item) (ref, link string, err error) {
	basic := func(user string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret))
	}
	title := clip(it.Title, 250)
	switch d.Kind {
	case Jira:
		auth := "Bearer " + secret
		if d.User != "" {
			auth = basic(d.User)
		}
		fields := map[string]any{
			"project": map[string]string{"key": d.Project}, "issuetype": map[string]string{"name": d.IssueType},
			"summary": title, "description": clip(it.Body, 30000), "labels": []string{"krino"},
		}
		if !it.Due.IsZero() {
			fields["duedate"] = it.Due.UTC().Format("2006-01-02")
		}
		reply, err := s.post(ctx, d.Address+"/rest/api/2/issue", map[string]any{"fields": fields}, auth)
		if err != nil {
			return "", "", err
		}
		var out struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(reply, &out) != nil || !ticketRef.MatchString(out.Key) {
			return "", "", errors.New("it accepted the ticket and did not say which one it is")
		}
		return out.Key, d.Address + "/browse/" + out.Key, nil
	case ServiceNow:
		doc := map[string]string{"short_description": clip(title, 160), "description": clip(it.Body, 30000)}
		reply, err := s.post(ctx, d.Address+"/api/now/table/"+d.Table, doc, basic(d.User))
		if err != nil {
			return "", "", err
		}
		var out struct {
			Result struct {
				Number string `json:"number"`
				ID     string `json:"sys_id"`
			} `json:"result"`
		}
		if json.Unmarshal(reply, &out) != nil || !ticketRef.MatchString(out.Result.Number) && !ticketRef.MatchString(out.Result.ID) {
			return "", "", errors.New("it accepted the ticket and did not say which one it is")
		}
		ref = out.Result.Number
		if ref == "" {
			ref = out.Result.ID
		}
		if ticketRef.MatchString(out.Result.ID) {
			link = d.Address + "/nav_to.do?uri=" + url.QueryEscape(d.Table+".do?sys_id="+out.Result.ID)
		}
		return ref, link, nil
	}
	return "", "", errors.New("that kind of destination takes messages, not tickets")
}

// ticketRef is what a ticket's number may look like. What another system
// answers is shown to people and put in links, so it is held to a form.
var ticketRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n-- // not in the middle of a character
	}
	return s[:n] + "…"
}
