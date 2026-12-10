package integrate

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
)

// Keychain resolves registry credentials from integrations: registry
// integrations by host, and the registries that belong to a cloud
// integration (ECR for EKS, ACR for AKS, Artifact Registry for GKE) using
// that integration's identity. A registry no integration covers resolves to
// anonymous, so the next credential source in the chain is tried.
func Keychain(ctx context.Context, all []Integration) authn.Keychain {
	return &keychain{ctx: ctx, all: all, cache: map[string]authn.AuthConfig{}}
}

type keychain struct {
	ctx   context.Context
	all   []Integration
	mu    sync.Mutex
	cache map[string]authn.AuthConfig
}

// RegistryHost normalises an endpoint to the host a registry reference uses.
func RegistryHost(endpoint string) string {
	h := strings.TrimSpace(endpoint)
	if u, err := url.Parse(h); err == nil && u.Host != "" {
		h = u.Host
	}
	h = strings.TrimSuffix(h, "/")
	switch h {
	case "docker.io", "registry-1.docker.io", "index.docker.io":
		return "index.docker.io"
	}
	return h
}

func (k *keychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	host := RegistryHost(target.RegistryStr())
	k.mu.Lock()
	defer k.mu.Unlock()
	if c, ok := k.cache[host]; ok {
		return authn.FromConfig(c), nil
	}
	cfg, found, err := k.lookup(host)
	if err != nil {
		return nil, fmt.Errorf("registry %s: %w", host, err)
	}
	if !found {
		return authn.Anonymous, nil
	}
	k.cache[host] = cfg
	return authn.FromConfig(cfg), nil
}

func (k *keychain) lookup(host string) (authn.AuthConfig, bool, error) {
	for _, in := range k.all {
		if in.Kind == KindRegistry && RegistryHost(in.Endpoint) == host {
			// A cloud registry authenticates with its cloud's credentials,
			// held by the registry integration or the one named by via.
			cloud := credentialsFor(in, k.all)
			switch {
			case in.Setting("anonymous") == "true":
				return authn.AuthConfig{}, false, nil
			case ecrHost.MatchString(host) && hasAny(cloud, "access_key_id"):
				u, p, err := ecrAuth(k.ctx, cloud, host)
				return authn.AuthConfig{Username: u, Password: p}, err == nil, err
			case acrHost.MatchString(host) && hasAny(cloud, "client_secret"):
				u, p, err := acrAuth(k.ctx, cloud, host)
				return authn.AuthConfig{Username: u, Password: p}, err == nil, err
			case garHost.MatchString(host) && hasAny(cloud, "service_account_key"):
				tok, _, err := googleToken(k.ctx, cloud)
				return authn.AuthConfig{Username: "oauth2accesstoken", Password: tok}, err == nil, err
			}
			c, err := registryAuth(in)
			return c, err == nil, err
		}
	}
	for _, in := range k.all {
		switch {
		case in.Kind == KindEKS && ecrHost.MatchString(host):
			u, p, err := ecrAuth(k.ctx, in, host)
			return authn.AuthConfig{Username: u, Password: p}, err == nil, err
		case in.Kind == KindAKS && acrHost.MatchString(host):
			u, p, err := acrAuth(k.ctx, in, host)
			return authn.AuthConfig{Username: u, Password: p}, err == nil, err
		case in.Kind == KindGKE && garHost.MatchString(host):
			tok, _, err := googleToken(k.ctx, in)
			return authn.AuthConfig{Username: "oauth2accesstoken", Password: tok}, err == nil, err
		}
	}
	return authn.AuthConfig{}, false, nil
}

// registryAuth reads a registry integration's credential. Every registry
// type Krino supports (Quay and Harbor robot accounts, Red Hat registry
// service accounts, GitHub, GitLab and Docker Hub tokens, Artifactory access
// tokens) is a username and a password-like secret; the type only changes
// how the username looks, and is checked so a mistake is caught early.
func registryAuth(in Integration) (authn.AuthConfig, error) {
	user := in.Setting("username")
	secretRole := "password"
	if _, ok := in.Secrets["token"]; ok {
		secretRole = "token"
	}
	pass, err := in.Secret(secretRole)
	if err != nil {
		return authn.AuthConfig{}, err
	}
	if user == "" {
		// Bearer-only registries (an Artifactory access token, say).
		return authn.AuthConfig{RegistryToken: pass}, nil
	}
	return authn.AuthConfig{Username: user, Password: pass}, nil
}

func hasAny(in Integration, secrets ...string) bool {
	for _, s := range secrets {
		if in.Secrets[s] != "" {
			return true
		}
	}
	return false
}
