package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/integrate"
)

func modelIntegration(endpoint string, settings map[string]string) integrate.Integration {
	return integrate.Integration{Name: "m", Kind: integrate.KindModel, Endpoint: endpoint, Settings: settings, Added: time.Now().UTC()}
}

// A model connection that could not be used safely is refused when it is
// added, so the mistake is not found in the middle of a scan.
func TestModelSettingsAreCheckedWhenAdded(t *testing.T) {
	for name, tc := range map[string]struct {
		in   integrate.Integration
		want string
	}{
		"plain http elsewhere": {modelIntegration("http://models.corp.example/v1", map[string]string{"model": "x"}), "not encrypted"},
		"unknown provider":     {modelIntegration("", map[string]string{"provider": "bard"}), "unknown provider"},
		"no model":             {modelIntegration("https://models.corp.example/v1", nil), "needs a model"},
		"bad effort":           {modelIntegration("", map[string]string{"provider": "anthropic", "effort": "extreme"}), "effort"},
		"bad max":              {modelIntegration("", map[string]string{"provider": "anthropic", "max": "lots"}), "max"},
		"bad send_names":       {modelIntegration("", map[string]string{"provider": "anthropic", "send_names": "yes"}), "send_names"},
		"bad fallback":         {modelIntegration("", map[string]string{"provider": "anthropic", "fallback": "never"}), "fallback"},
	} {
		if err := checkModelSettings(tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error mentioning %q", name, err, tc.want)
		}
	}
	for name, in := range map[string]integrate.Integration{
		// The key is not needed to save a connection, only to use it.
		"claude without its key yet": modelIntegration("", map[string]string{"provider": "anthropic"}),
		"private model on this host": modelIntegration("http://localhost:11434/v1", map[string]string{"model": "llama3.3"}),
		"private path accepted":      modelIntegration("http://models.corp.example/v1", map[string]string{"model": "x", "allow_http": "true"}),
	} {
		if err := checkModelSettings(in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key can never be given as a plain setting.
	withKey := modelIntegration("", map[string]string{"provider": "anthropic", "api_key": "sk-oops"})
	if err := integrate.Validate(withKey); err == nil || !strings.Contains(err.Error(), "secret reference") {
		t.Errorf("a key given with --set was accepted: %v", err)
	}
}

func TestModelCheckAsksOneHarmlessQuestion(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		if r.Header.Get("Authorization") != "Bearer the-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "served", "choices": []any{map[string]any{
			"finish_reason": "stop", "message": map[string]any{"content": `{"ok":true}`}}}})
	}))
	defer srv.Close()
	t.Setenv("KRINO_TEST_MODEL_KEY", "the-key")
	st := integrate.Store{Path: filepath.Join(t.TempDir(), "integrations.json")}
	in := integrate.Integration{Name: "local", Kind: integrate.KindModel, Endpoint: srv.URL + "/v1",
		Settings: map[string]string{"model": "llama", "max": "7", "send_names": "true"},
		Secrets:  map[string]string{"api_key": "env:KRINO_TEST_MODEL_KEY"}, Added: time.Now().UTC()}
	if err := st.Put(in); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := checkModel(context.Background(), st, in, &out); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{"provider    openai", "model       llama", "answered    yes", "as served", "the 7 most urgent", "sent as they are", "--chat"} {
		if !strings.Contains(out.String(), must) {
			t.Errorf("the check does not say %q:\n%s", must, out.String())
		}
	}
	if strings.Contains(out.String(), "the-key") {
		t.Error("the check printed the key")
	}
	if len(bodies) != 1 || !strings.Contains(bodies[0], "connection test") {
		t.Errorf("the check sent %d requests: %v", len(bodies), bodies)
	}

	// A key that is not accepted is said plainly.
	t.Setenv("KRINO_TEST_MODEL_KEY", "wrong")
	if err := checkModel(context.Background(), st, in, io.Discard); err == nil || !strings.Contains(err.Error(), "credential was not accepted") {
		t.Errorf("got %v", err)
	}

	// Only a model connection can be used as a model.
	if err := st.Put(integrate.Integration{Name: "harbor", Kind: integrate.KindRegistry, Endpoint: "https://harbor.example", Settings: map[string]string{"anonymous": "true"}, Added: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := modelFor(st, "harbor"); err == nil || !strings.Contains(err.Error(), "not a model") {
		t.Errorf("got %v", err)
	}
	if _, _, err := modelFor(st, "nosuch"); err == nil {
		t.Error("an unknown name was accepted")
	}
}

// A wrong model name is reported before anything is scanned.
func TestAssessChecksTheModelFirst(t *testing.T) {
	t.Setenv("KRINO_INTEGRATIONS", filepath.Join(t.TempDir(), "integrations.json"))
	if err := assessCmd([]string{"alpine:3.20", "--model-preview"}); err == nil || !strings.Contains(err.Error(), "--model NAME") {
		t.Errorf("got %v", err)
	}
	start := time.Now()
	// A model has to be given a job: nothing is sent just because one is named.
	if err := assessCmd([]string{"alpine:3.20", "--model", "nosuch"}); err == nil || !strings.Contains(err.Error(), "--chat") {
		t.Errorf("got %v", err)
	}
	if err := assessCmd([]string{"alpine:3.20", "--chat"}); err == nil || !strings.Contains(err.Error(), "--model NAME") {
		t.Errorf("got %v", err)
	}
	// The chat is never served to other machines.
	if err := assessCmd([]string{"alpine:3.20", "--model", "nosuch", "--chat", "--chat-addr", "0.0.0.0:8080"}); err == nil || !strings.Contains(err.Error(), "this machine only") {
		t.Errorf("got %v", err)
	}
	err := assessCmd([]string{"registry.invalid/never/pulled:1", "--model", "nosuch", "--model-explain", "--offline"})
	if err == nil || !strings.Contains(err.Error(), "nosuch") {
		t.Errorf("got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Error("the model name was not checked before the scan started")
	}
}
