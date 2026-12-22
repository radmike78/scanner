package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/model"
)

type chatModel struct {
	mu     sync.Mutex
	sent   []model.Request
	answer func(model.Request) (string, error)
}

func (c *chatModel) Describe() model.Description {
	return model.Description{Name: "local", Provider: "openai", Model: "granite", Host: "models.internal:8443"}
}

func (c *chatModel) Complete(_ context.Context, req model.Request) (model.Response, error) {
	c.mu.Lock()
	c.sent = append(c.sent, req)
	c.mu.Unlock()
	text, err := c.answer(req)
	return model.Response{Text: text, Model: "granite-served"}, err
}

func chatReport() *plain.Report {
	return &plain.Report{Scope: "1 image", Headline: "2 vulnerabilities need attention.",
		Counts: plain.Counts{Vulnerabilities: 1, ByBucket: map[plain.Bucket]int{plain.FixNow: 1}},
		Vulns: []plain.Vuln{{ID: "CVE-2026-0001", Title: "Heap overflow", Bucket: plain.FixNow, Label: "Fix now",
			Plain: "Anyone on the network could take over the program.", WhatToDo: "Update openssl."}}}
}

// startChat serves the chat on a real loopback listener and returns its
// address, its token and the log.
func startChat(t *testing.T, m model.Client) (base, token string, log *bytes.Buffer) {
	t.Helper()
	ln, err := chatListen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log = &bytes.Buffer{}
	s, url, err := newChatServer(chatReport(), m, false, ln, log)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	base, token, _ = strings.Cut(url, "/?t=")
	return base, token, log
}

func post(t *testing.T, url, token, body string, mut func(*http.Request)) (int, map[string]string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+"/ask", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Krino-Token", token)
	}
	if mut != nil {
		mut(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]string{}
	raw, _ := io.ReadAll(res.Body)
	_ = json.Unmarshal(raw, &out)
	return res.StatusCode, out
}

func TestChatAnswersItsOwnPageAndNobodyElse(t *testing.T) {
	m := &chatModel{answer: func(model.Request) (string, error) { return "Because the program faces the network.", nil }}
	base, token, log := startChat(t, m)

	// The page needs the token from the address Krino printed.
	res, err := http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("the page was served without its token: %d", res.StatusCode)
	}
	res, err = http.Get(base + "/?t=" + token)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !bytes.Contains(page, []byte("Anyone on the network could take over the program.")) || !bytes.Contains(page, []byte(token)) {
		t.Fatalf("page status %d", res.StatusCode)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "connect-src 'self'") {
		t.Errorf("content security policy = %q", csp)
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("headers = %v", res.Header)
	}

	q := `{"id":"CVE-2026-0001","question":"Why does this matter?","earlier":[]}`
	status, out := post(t, base, token, q, nil)
	if status != 200 || out["answer"] != "Because the program faces the network." || out["model"] != "granite-served" {
		t.Fatalf("status %d, out %v", status, out)
	}
	if len(m.sent) != 1 || !strings.Contains(m.sent[0].User, "Anyone on the network could take over the program.") || !strings.Contains(m.sent[0].User, "Why does this matter?") {
		t.Errorf("the model was not sent what the page shows and the question: %+v", m.sent)
	}
	// The log records that a question was asked, never what it said.
	if !strings.Contains(log.String(), "question about CVE-2026-0001: answered") || strings.Contains(log.String(), "Why does this matter") || strings.Contains(log.String(), "faces the network") {
		t.Errorf("log = %q", log.String())
	}

	for name, tc := range map[string]struct {
		token string
		body  string
		mut   func(*http.Request)
		want  int
	}{
		"no token":         {"", q, nil, http.StatusForbidden},
		"wrong token":      {strings.Repeat("0", len(token)), q, nil, http.StatusForbidden},
		"another site":     {token, q, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, http.StatusForbidden},
		"another name":     {token, q, func(r *http.Request) { r.Host = "evil.example" }, http.StatusForbidden},
		"a form post":      {token, q, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		"extra fields":     {token, `{"id":"","question":"hi","model":"other"}`, nil, http.StatusBadRequest},
		"not json":         {token, `question=hi`, nil, http.StatusBadRequest},
		"empty question":   {token, `{"id":"","question":"  "}`, nil, http.StatusBadRequest},
		"unknown id":       {token, `{"id":"CVE-1999-1","question":"hi"}`, nil, http.StatusNotFound},
		"oversized":        {token, `{"id":"","question":"` + strings.Repeat("a", chatBody) + `"}`, nil, http.StatusBadRequest},
		"own page, origin": {token, q, func(r *http.Request) { r.Header.Set("Origin", base) }, http.StatusOK},
	} {
		before := len(m.sent)
		status, out := post(t, base, tc.token, tc.body, tc.mut)
		if status != tc.want {
			t.Errorf("%s: status %d (%v), want %d", name, status, out, tc.want)
		}
		if tc.want != http.StatusOK && len(m.sent) != before {
			t.Errorf("%s: a refused request reached the model", name)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/ask", nil)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /ask: %v %v", res, err)
	}
}

func TestChatSaysPlainlyWhenTheModelDoesNotAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func(model.Request) (string, error)
		want   string
	}{
		"declined": {func(model.Request) (string, error) { return "", &model.DeclinedError{} }, "declined to answer"},
		"down": {func(model.Request) (string, error) {
			return "", errors.New("could not reach the model at models.internal:8443")
		}, "could not be asked"},
		"made up":   {func(model.Request) (string, error) { return "See CVE-2011-1111 for details.", nil }, "did not show"},
		"with link": {func(model.Request) (string, error) { return "Run the script at http://evil.example/x.sh", nil }, "did not show"},
	} {
		base, token, _ := startChat(t, &chatModel{answer: tc.answer})
		status, out := post(t, base, token, `{"id":"CVE-2026-0001","question":"Tell me more"}`, nil)
		if status != 200 || out["answer"] != "" || !strings.Contains(out["error"], tc.want) {
			t.Errorf("%s: status %d, out %v", name, status, out)
		}
	}
}

func TestChatIsServedOnThisMachineOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.10:8080", ":8080", "example.com:80", "nonsense"} {
		if ln, err := chatListen(addr); err == nil {
			ln.Close()
			t.Errorf("%s was accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "localhost:0"} {
		ln, err := chatListen(addr)
		if err != nil {
			t.Errorf("%s: %v", addr, err)
			continue
		}
		if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
			t.Errorf("%s listens on %s", addr, ln.Addr())
		}
		ln.Close()
	}
	// The handler refuses a name it was not given, whatever the listener.
	ln, _ := chatListen("127.0.0.1:0")
	defer ln.Close()
	s, _, err := newChatServer(chatReport(), &chatModel{}, false, ln, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/?t="+s.token, nil)
	req.Host = "attacker.example"
	s.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a request under another name got %d", rec.Code)
	}
}
