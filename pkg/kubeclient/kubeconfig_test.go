package kubeclient

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const kc = `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod
  cluster: {server: "https://api.prod.example:6443", certificate-authority-data: "%s"}
- name: lab
  cluster: {server: "https://lab.example:6443", insecure-skip-tls-verify: true}
users:
- name: reader
  user: {token: "tok-123"}
- name: aws
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: %s
      args: ["eks", "get-token"]
contexts:
- name: prod
  context: {cluster: prod, user: reader}
- name: lab
  context: {cluster: lab, user: reader}
- name: eks
  context: {cluster: prod, user: aws}
`

func write(t *testing.T, plugin string) string {
	p := filepath.Join(t.TempDir(), "config")
	body := strings.Replace(kc, "%s", "", 1)
	body = strings.Replace(body, "%s", plugin, 1)
	os.WriteFile(p, []byte(body), 0o600)
	return p
}

func TestTokenContextsLoad(t *testing.T) {
	cfg, err := FromKubeconfig(write(t, "aws"), LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://api.prod.example:6443" || cfg.Token != "tok-123" || cfg.Insecure {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestInsecureAndExecAreOptIn(t *testing.T) {
	p := write(t, "aws")
	if _, err := FromKubeconfig(p, LoadOptions{Context: "lab"}); err == nil || !strings.Contains(err.Error(), "disables certificate verification") {
		t.Errorf("insecure: %v", err)
	}
	if cfg, err := FromKubeconfig(p, LoadOptions{Context: "lab", AllowInsecure: true}); err != nil || !cfg.Insecure {
		t.Errorf("insecure allowed: %+v %v", cfg, err)
	}
	if _, err := FromKubeconfig(p, LoadOptions{Context: "eks"}); err == nil || !strings.Contains(err.Error(), "exec credential plugin") {
		t.Errorf("exec: %v", err)
	}
}

func TestAnExecPluginIsRunAndItsTokenUsed(t *testing.T) {
	dir := t.TempDir()
	plugin := filepath.Join(dir, "fake-plugin")
	os.WriteFile(plugin, []byte("#!/bin/sh\ncase \"$KUBERNETES_EXEC_INFO\" in *ExecCredential*) ;; *) exit 3;; esac\n"+
		`echo '{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"from-plugin","expirationTimestamp":"2099-01-01T00:00:00Z"}}'`+"\n"), 0o700)
	cfg, err := FromKubeconfig(write(t, plugin), LoadOptions{Context: "eks", AllowExec: true})
	if err != nil {
		t.Fatal(err)
	}
	tok, exp, err := cfg.TokenSource(context.Background())
	if err != nil || tok != "from-plugin" || exp.Year() != 2099 {
		t.Errorf("tok=%q exp=%v err=%v", tok, exp, err)
	}
}

func TestCredentialTrust(t *testing.T) {
	for _, cfg := range []Config{{Server: "https://cluster.invalid", Insecure: true, Token: "fixture"}, {Server: "https://user@cluster.invalid"}, {Server: "https://cluster.invalid?tenant=other"}} {
		if _, err := New(cfg); err == nil {
			t.Fatal("unsafe client")
		}
	}
	p := write(t, "aws")
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := FromKubeconfig(p, LoadOptions{}); err == nil {
		t.Fatal("exposed credential accepted")
	}
	plugin := filepath.Join(t.TempDir(), "broken")
	if err := os.WriteFile(plugin, []byte("#!/bin/sh\necho private-fixture >&2\nexit 5\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runExec(t.Context(), ExecSpec{Command: plugin}, "", nil); err == nil || strings.Contains(err.Error(), "private-fixture") {
		t.Fatal("credential diagnostic leaked")
	}
}
