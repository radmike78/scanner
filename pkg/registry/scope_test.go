package registry

import (
	"github.com/google/go-containerregistry/pkg/name"
	"strings"
	"testing"
)

func TestRepositoryScope(t *testing.T) {
	auths, err := parseDockerConfig([]byte(`{"auths":{"registry.example.com/billing":{"username":"project"},"registry.example.com/billing/api":{"username":"api"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	k := fileKeychain{auths: auths}
	for _, tc := range []struct{ repo, want string }{{"billing/api", "api"}, {"billing/api/frontend", "api"}, {"billing/ui", "project"}, {"billing-other/ui", ""}, {"other/service", ""}} {
		if got := resolve(t, k, "registry.example.com/"+tc.repo+":1"); got.Username != tc.want {
			t.Errorf("credential scope mismatch for %s", tc.repo)
		}
	}
}
func TestRejectAmbiguousCredentials(t *testing.T) {
	for _, host := range []string{"https://private-sentinel@registry.example.com", "https://registry.example.com?private-sentinel", "registry.example.com/#private-sentinel", "registry.example.com/../other", "registry.example.com/%2e%2e", "registry.example.com:0", "registry.example.com:65536", "registry.example.com//other", "file:///tmp/other", "registry.example.com:abc"} {
		_, err := parseDockerConfig([]byte(`{"auths":{"` + host + `":{"username":"user"}}}`))
		if err == nil || strings.Contains(err.Error(), "private-sentinel") {
			t.Error("accepted malformed registry URL or leaked a value")
		}
	}
	for _, doc := range []string{
		`{"auths":{"docker.io":{"username":"one"},"index.docker.io":{"username":"two"}}}`,
		`{"auths":{"registry.example.com":{"username":"one","username":"two"}}}`,
		`{"auths":{"private-sentinel":{"auth":"!"}}}`,
	} {
		_, err := parseDockerConfig([]byte(doc))
		if err == nil || strings.Contains(err.Error(), "private-sentinel") {
			t.Error("ambiguous config or unsafe diagnostic")
		}
	}
}

func TestCredentialTransportBoundary(t *testing.T) {
	const target = "registry.example.com/billing/api:1"
	k, _, err := (Auth{Token: "synthetic"}).KeychainFor(target, false)
	if err != nil {
		t.Fatal(err)
	}
	other, err := name.ParseReference("other.example.com/library/test:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Resolve(other.Context()); err == nil {
		t.Fatal("keychain reused outside registry")
	}
	for _, a := range []Auth{{Token: "synthetic"}, {AuthFile: "unused"}, {}, {Anonymous: true, Token: "synthetic"}} {
		if _, _, err := a.KeychainFor(target, true); err == nil {
			t.Fatal("unverified TLS accepted credentials")
		}
	}
	if _, _, err := (Auth{Username: "a"}).KeychainFor("localhost:5000/test/app:1", false); err == nil {
		t.Fatal("implicit HTTP allowed")
	}
	if _, _, err := (Auth{Anonymous: true}).KeychainFor(target, true); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialInputLimits(t *testing.T) {
	p := write(t, "credentials", strings.Repeat(" ", maxCredentialBytes+1))
	if _, err := LoadDockerConfig(p); err == nil {
		t.Fatal("oversized config")
	}
	if _, err := LoadPullSecret(p); err == nil {
		t.Fatal("oversized secret")
	}
	if _, err := LoadPullSecret(write(t, "bad", "kind: private-sentinel\ndata:\n  .dockerconfigjson: '!'")); err == nil || strings.Contains(err.Error(), "private-sentinel") {
		t.Error("unsafe diagnostic")
	}
}
