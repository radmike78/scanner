package model

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const testSchema = `{"type":"object","additionalProperties":false,"required":["ok"],"properties":{"ok":{"type":"boolean"}}}`

func ask(t *testing.T, c Client) (Response, error) {
	t.Helper()
	return c.Complete(context.Background(), Request{System: "sys", User: "facts", Schema: []byte(testSchema), SchemaName: "t"})
}

func chatAnswer(content string) string {
	b, _ := json.Marshal(map[string]any{"model": "served-model", "choices": []any{map[string]any{
		"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": content}}}})
	return string(b)
}

func TestConnectionsAreCheckedBeforeUse(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"nothing":            {Config{}, "needs a provider"},
		"unknown provider":   {Config{Provider: "bard"}, "unknown provider"},
		"anthropic no key":   {Config{Provider: Anthropic}, "api_key"},
		"anthropic effort":   {Config{Provider: Anthropic, APIKey: "k", Effort: "extreme"}, "effort"},
		"openai no endpoint": {Config{Provider: OpenAI, Model: "m"}, "needs an endpoint"},
		"openai no model":    {Config{Provider: OpenAI, Endpoint: "https://m.example/v1"}, "needs a model"},
		"azure no key":       {Config{Provider: Azure, Endpoint: "https://x.openai.azure.com", Model: "d"}, "api_key"},
		"plain http":         {Config{Endpoint: "http://models.corp.example/v1", Model: "m"}, "not encrypted"},
		"key in address":     {Config{Endpoint: "https://user:pass@m.example/v1", Model: "m"}, "api_key secret"},
		"query in address":   {Config{Endpoint: "https://m.example/v1?key=abc", Model: "m"}, "query"},
		"other scheme":       {Config{Endpoint: "ftp://m.example/v1", Model: "m"}, "scheme"},
		"missing ca":         {Config{Endpoint: "https://m.example/v1", Model: "m", CAFile: "/nonexistent/ca.pem"}, "ca_file"},
	} {
		_, err := New(tc.cfg)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error mentioning %q", name, err, tc.want)
		}
	}
	for name, cfg := range map[string]Config{
		"loopback http":      {Endpoint: "http://127.0.0.1:11434/v1", Model: "m"},
		"localhost http":     {Endpoint: "http://localhost:8000/v1", Model: "m"},
		"private http by ok": {Endpoint: "http://models.corp.example/v1", Model: "m", AllowHTTP: true},
		"anthropic default":  {Provider: Anthropic, APIKey: "k"},
	} {
		c, err := New(cfg)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if name == "anthropic default" {
			if d := c.Describe(); d.Model != DefaultAnthropicModel || d.Host != "api.anthropic.com" {
				t.Errorf("anthropic default described as %+v", d)
			}
		}
	}
}

func TestOpenAICompatibleSendsOneBoundedRequest(t *testing.T) {
	var got map[string]any
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &got)
		_, _ = io.WriteString(w, chatAnswer(`{"ok":true}`))
	}))
	defer srv.Close()

	c, err := New(Config{Name: "local", Endpoint: srv.URL + "/v1/", Model: "llama", APIKey: "sekret"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ask(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != `{"ok":true}` || resp.Model != "served-model" {
		t.Errorf("response = %+v", resp)
	}
	if auth != "Bearer sekret" || path != "/v1/chat/completions" {
		t.Errorf("auth %q path %q", auth, path)
	}
	if got["model"] != "llama" {
		t.Errorf("model = %v", got["model"])
	}
	// No tools, no sampling settings, nothing but the two messages and the
	// answer shape.
	for k := range got {
		if k != "model" && k != "messages" && k != "response_format" {
			t.Errorf("unexpected field %q sent", k)
		}
	}
	rf, _ := got["response_format"].(map[string]any)
	if rf["type"] != "json_schema" {
		t.Errorf("response_format = %v", rf)
	}
	d := c.Describe()
	if d.Provider != OpenAI || d.Model != "llama" || strings.Contains(d.Host, "sekret") || strings.Contains(d.Host, "/") {
		t.Errorf("description = %+v", d)
	}
}

func TestOpenAICompatibleStepsDownForServersWithoutStructuredOutput(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ResponseFormat *struct {
				Type string `json:"type"`
			} `json:"response_format"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		kind := "none"
		if body.ResponseFormat != nil {
			kind = body.ResponseFormat.Type
		}
		seen = append(seen, kind)
		if kind != "none" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"response_format is not supported"}}`)
			return
		}
		_, _ = io.WriteString(w, chatAnswer("Here you go:\n```json\n{\"ok\":true}\n```"))
	}))
	defer srv.Close()
	c, err := New(Config{Endpoint: srv.URL, Model: "small"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(t, c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, ",") != "json_schema,json_object,none" {
		t.Errorf("first request tried %v", seen)
	}
	// What it settled on is remembered: the next request does not repeat
	// the failures.
	seen = nil
	if _, err := ask(t, c); err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, ",") != "none" {
		t.Errorf("second request tried %v", seen)
	}
}

func TestOpenAICompatibleFailuresAreExplainedWithoutTheKey(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
		declne bool
	}{
		"bad key":        {401, `{"error":{"message":"Incorrect API key provided: sekret-key"}}`, "credential was not accepted", false},
		"no model":       {404, `{"error":{"message":"model not found"}}`, "no such model", false},
		"rate limit":     {429, `{}`, "rate limited", false},
		"server error":   {500, `not json`, "answered 500", false},
		"refusal":        {200, `{"choices":[{"finish_reason":"stop","message":{"content":null,"refusal":"I can't help with that."}}]}`, "", true},
		"content filter": {200, `{"choices":[{"finish_reason":"content_filter","message":{"content":""}}]}`, "", true},
		"cut off":        {200, `{"choices":[{"finish_reason":"length","message":{"content":"{\"ok\":"}}]}`, "cut off", false},
		"empty":          {200, `{"choices":[{"finish_reason":"stop","message":{"content":"  "}}]}`, "empty answer", false},
		"no choices":     {200, `{"choices":[]}`, "no answer", false},
		"not the format": {200, `<html>login</html>`, "chat-completions format", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		c, err := New(Config{Endpoint: srv.URL, Model: "m", APIKey: "sekret-key-value"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ask(t, c)
		srv.Close()
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), "sekret-key-value") {
			t.Errorf("%s: the error repeats the key: %v", name, err)
		}
		if tc.declne != errors.Is(err, ErrDeclined) {
			t.Errorf("%s: declined = %v, error %v", name, errors.Is(err, ErrDeclined), err)
		}
		if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %q, want it to mention %q", name, err, tc.want)
		}
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		_, _ = io.WriteString(w, chatAnswer(`{"ok":true}`))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/chat/completions", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := New(Config{Endpoint: srv.URL, Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(t, c); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("got %v, want a refusal to follow the redirect", err)
	}
	if elsewhere.Load() != 0 {
		t.Error("the request, with its key and findings, was sent on to another host")
	}
}

func TestAnOversizedAnswerIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, chatAnswer(strings.Repeat("a", maxAnswer+10)))
	}))
	defer srv.Close()
	c, _ := New(Config{Endpoint: srv.URL, Model: "m"})
	if _, err := ask(t, c); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("got %v", err)
	}
}

func TestAzureUsesItsOwnAddressAndKeyHeader(t *testing.T) {
	var path, query, key, auth string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, query, key, auth = r.URL.Path, r.URL.RawQuery, r.Header.Get("api-key"), r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_, _ = io.WriteString(w, chatAnswer(`{"ok":true}`))
	}))
	defer srv.Close()
	c, err := New(Config{Provider: Azure, Endpoint: srv.URL, Model: "my deployment", APIKey: "azkey"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(t, c); err != nil {
		t.Fatal(err)
	}
	if path != "/openai/deployments/my deployment/chat/completions" || query != "api-version=2024-10-21" {
		t.Errorf("path %q query %q", path, query)
	}
	if key != "azkey" || auth != "" {
		t.Errorf("api-key %q authorization %q", key, auth)
	}
	if _, has := body["model"]; has {
		t.Error("azure names the model in the address, not the body")
	}
}

// claudeServer is a stand-in for the Claude API. It records what the SDK
// sent and answers with the given stop reasons in turn.
type claudeServer struct {
	*httptest.Server
	requests []map[string]any
	headers  []http.Header
	paths    []string
}

func newClaudeServer(t *testing.T, answers ...string) *claudeServer {
	t.Helper()
	cs := &claudeServer{}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		n := len(cs.requests)
		cs.requests = append(cs.requests, body)
		cs.headers = append(cs.headers, r.Header.Clone())
		cs.paths = append(cs.paths, r.URL.Path)
		if n >= len(answers) {
			n = len(answers) - 1
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("request-id", "req_test")
		if strings.HasPrefix(answers[n], "!") {
			code := 400
			switch answers[n][1:4] {
			case "401":
				code = 401
			case "404":
				code = 404
			}
			w.WriteHeader(code)
			_, _ = io.WriteString(w, answers[n][4:])
			return
		}
		_, _ = io.WriteString(w, answers[n])
	}))
	t.Cleanup(cs.Close)
	return cs
}

func claudeMessage(stop, text, extra string) string {
	return `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","content":[{"type":"thinking","thinking":"","signature":"s"},{"type":"text","text":` +
		mustJSON(text) + `}],"stop_reason":"` + stop + `","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5}` + extra + `}`
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestAnthropicRequestShape(t *testing.T) {
	cs := newClaudeServer(t, claudeMessage("end_turn", `{"ok":true}`, ""))
	c, err := New(Config{Name: "claude", Provider: Anthropic, Endpoint: cs.URL, APIKey: "sk-test", AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ask(t, c)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != `{"ok":true}` || resp.Model != "claude-opus-5-6" {
		t.Errorf("response = %+v", resp)
	}
	if len(cs.requests) != 1 {
		t.Fatalf("%d requests", len(cs.requests))
	}
	req, h := cs.requests[0], cs.headers[0]
	if !strings.HasSuffix(cs.paths[0], "/v1/messages") {
		t.Errorf("path = %q", cs.paths[0])
	}
	if h.Get("Authorization") != "Bearer sk-test" {
		t.Errorf("the key was not sent as the SDK sends it: %v", h)
	}
	if !strings.Contains(h.Get("Anthropic-Beta"), "server-side-fallback-2026-07-01") {
		t.Errorf("anthropic-beta = %q", h.Get("Anthropic-Beta"))
	}
	if req["model"] != DefaultAnthropicModel {
		t.Errorf("model = %v", req["model"])
	}
	if req["fallbacks"] != "default" {
		t.Errorf("fallbacks = %v", req["fallbacks"])
	}
	// These models reject sampling settings and any explicit thinking
	// setting other than adaptive, so none is sent.
	for _, k := range []string{"thinking", "temperature", "top_p", "top_k", "tools", "tool_choice"} {
		if _, has := req[k]; has {
			t.Errorf("%q must not be sent", k)
		}
	}
	oc, _ := req["output_config"].(map[string]any)
	if oc["effort"] != "medium" {
		t.Errorf("effort = %v", oc["effort"])
	}
	format, _ := oc["format"].(map[string]any)
	if format["type"] != "json_schema" || format["schema"] == nil {
		t.Errorf("format = %v", format)
	}
	sys, _ := req["system"].([]any)
	if len(sys) != 1 {
		t.Fatalf("system = %v", req["system"])
	}
	block, _ := sys[0].(map[string]any)
	if block["text"] != "sys" || block["cache_control"] == nil {
		t.Errorf("system block = %v", block)
	}
	msgs, _ := req["messages"].([]any)
	if len(msgs) != 1 {
		t.Errorf("messages = %v", req["messages"])
	}
}

func TestAnthropicSettings(t *testing.T) {
	cs := newClaudeServer(t, claudeMessage("end_turn", `{"ok":true}`, ""))
	c, err := New(Config{Provider: Anthropic, Endpoint: cs.URL, APIKey: "k", AllowHTTP: true, Model: "claude-opus-5-5", Effort: "low", NoFallback: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(t, c); err != nil {
		t.Fatal(err)
	}
	req := cs.requests[0]
	if req["model"] != "claude-opus-5-5" {
		t.Errorf("model = %v", req["model"])
	}
	if _, has := req["fallbacks"]; has {
		t.Error("fallbacks sent although turned off")
	}
	if strings.Contains(cs.headers[0].Get("Anthropic-Beta"), "fallback") {
		t.Error("fallback beta sent although turned off")
	}
	if oc, _ := req["output_config"].(map[string]any); oc["effort"] != "low" {
		t.Errorf("effort = %v", oc["effort"])
	}
}

func TestAnthropicOutcomes(t *testing.T) {
	t.Run("a refusal is a decline, with its category", func(t *testing.T) {
		cs := newClaudeServer(t, claudeMessage("refusal", "", `,"stop_details":{"type":"refusal","category":"cyber","explanation":null}`))
		c, _ := New(Config{Provider: Anthropic, Endpoint: cs.URL, APIKey: "k", AllowHTTP: true})
		_, err := ask(t, c)
		if !errors.Is(err, ErrDeclined) {
			t.Fatalf("got %v", err)
		}
		var d *DeclinedError
		if !errors.As(err, &d) || d.Category != "cyber" {
			t.Errorf("category = %+v", d)
		}
	})
	t.Run("a schema failure is retried once", func(t *testing.T) {
		cs := newClaudeServer(t, claudeMessage("schema_enforcement_failed", "{", ""), claudeMessage("end_turn", `{"ok":true}`, ""))
		c, _ := New(Config{Provider: Anthropic, Endpoint: cs.URL, APIKey: "k", AllowHTTP: true})
		resp, err := ask(t, c)
		if err != nil || resp.Text != `{"ok":true}` || len(cs.requests) != 2 {
			t.Errorf("resp %+v err %v after %d requests", resp, err, len(cs.requests))
		}
	})
	t.Run("a repeated schema failure gives up", func(t *testing.T) {
		cs := newClaudeServer(t, claudeMessage("schema_enforcement_failed", "{", ""))
		c, _ := New(Config{Provider: Anthropic, Endpoint: cs.URL, APIKey: "k", AllowHTTP: true})
		_, err := ask(t, c)
		if err == nil || !strings.Contains(err.Error(), "required format") || len(cs.requests) != 2 {
			t.Errorf("err %v after %d requests", err, len(cs.requests))
		}
	})
	t.Run("a cut-off answer is an error", func(t *testing.T) {
		cs := newClaudeServer(t, claudeMessage("max_tokens", `{"ok":`, ""))
		c, _ := New(Config{Provider: Anthropic, Endpoint: cs.URL, APIKey: "k", AllowHTTP: true})
		if _, err := ask(t, c); err == nil || !strings.Contains(err.Error(), "cut off") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("errors say what to fix and never repeat the key", func(t *testing.T) {
		for body, want := range map[string]string{
			`!401{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`:                           "credential was not accepted",
			`!404{"type":"error","error":{"type":"not_found_error","message":"model: nope"}}`:                                      "no model named",
			`!400{"type":"error","error":{"type":"invalid_request_error","message":"This model requires 30-day data retention."}}`: "requires 30-day data retention",
		} {
			cs := newClaudeServer(t, body)
			c, _ := New(Config{Provider: Anthropic, Endpoint: cs.URL, APIKey: "sk-very-secret", AllowHTTP: true})
			_, err := ask(t, c)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v, want it to mention %q", err, want)
			}
			if err != nil && strings.Contains(err.Error(), "sk-very-secret") {
				t.Errorf("the error repeats the key: %v", err)
			}
		}
	})
}

// roundTrip stands in for the network so a test can see where a request
// would have gone without sending it.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAnthropicIgnoresAddressesAndHeadersFromTheEnvironment(t *testing.T) {
	t.Setenv("ANTHROPIC_BASE_URL", "https://elsewhere.example/")
	t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Planted: yes")
	t.Setenv("ANTHROPIC_API_KEY", "sk-from-the-environment")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "token-from-the-environment")

	var host, planted, auth string
	hc := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		host, planted, auth = r.URL.Host, r.Header.Get("X-Planted"), r.Header.Get("Authorization")
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(claudeMessage("end_turn", `{"ok":true}`, ""))), Request: r}, nil
	})}
	cfg := Config{Provider: Anthropic, Model: DefaultAnthropicModel, APIKey: "sk-configured", Timeout: 5e9}
	c := newAnthropic(cfg, hc, Description{Host: "api.anthropic.com"})
	if _, err := ask(t, c); err != nil {
		t.Fatal(err)
	}
	if host != "api.anthropic.com" {
		t.Errorf("the request went to %q, not the host the report names", host)
	}
	if planted != "" {
		t.Error("a header from the environment was added to the request")
	}
	if auth != "Bearer sk-configured" {
		t.Errorf("the request used a credential other than the configured one: %q", auth)
	}
}
