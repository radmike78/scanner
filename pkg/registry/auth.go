// Package registry resolves the credentials a scan needs to pull an image.
//
// A scanner that only reads public images is a demo. Real inventories live in
// private registries, and the credentials for them already exist in one of a
// handful of places: a Kubernetes pull secret, Podman's auth.json, Docker's
// config.json, or a cloud credential helper. None of those should have to be
// re-entered for this tool, and none of them should be handled carelessly.
//
// Three rules shape this package:
//
//   - Credentials are never logged, never written into scan output, and never
//     travel in a bundle. A scan result is a document people share; a password
//     that reaches it is a password that has leaked.
//   - Sources are tried in a stated order and the winner is reported by name,
//     so "it used the wrong account" is a five-second diagnosis instead of an
//     afternoon.
//   - Anonymous access is a fallback, not a silent default. When credentials
//     were expected and none were found, the scan says so rather than
//     returning a confident 401.
package registry

import (
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"sigs.k8s.io/yaml"
)

// Auth describes where a scan should get its registry credentials.
type Auth struct {
	// Username and Password are explicit credentials, usually from a CI secret.
	Username string
	Password string
	// Token is a bearer or identity token, used instead of a password.
	Token string

	// AuthFile is a Docker config.json or Podman auth.json.
	AuthFile string
	// PullSecret is a Kubernetes secret: a full Secret object in JSON or YAML,
	// or the bare .dockerconfigjson it contains.
	PullSecret string

	// Integrations resolves credentials from configured integrations
	// (krino integrate): registries, and the registries of cloud platforms.
	Integrations authn.Keychain

	// Anonymous forces unauthenticated access, which is worth having explicitly
	// when a machine has stale credentials that would otherwise be used.
	Anonymous bool
}

// Keychain builds the credential chain, and returns the order it will try so a
// caller can print it. Explicit credentials beat files, files beat the
// ambient environment, and anonymous is last.
func (a Auth) Keychain() (authn.Keychain, []string, error) {
	var chain []authn.Keychain
	var order []string

	if a.Anonymous {
		return authn.NewMultiKeychain(anonymousKeychain{}), []string{"anonymous (forced)"}, nil
	}

	if a.Username != "" || a.Password != "" || a.Token != "" {
		chain = append(chain, staticKeychain{authn.AuthConfig{
			Username:      a.Username,
			Password:      a.Password,
			RegistryToken: a.Token,
		}})
		order = append(order, "explicit credentials")
	}

	if a.Integrations != nil {
		chain = append(chain, a.Integrations)
		order = append(order, "configured integrations")
	}

	if a.PullSecret != "" {
		auths, err := LoadPullSecret(a.PullSecret)
		if err != nil {
			return nil, nil, fmt.Errorf("pull secret %s: %w", a.PullSecret, err)
		}
		chain = append(chain, fileKeychain{auths: auths})
		order = append(order, fmt.Sprintf("pull secret %s (%d registr%s)", a.PullSecret, len(auths), plural(len(auths))))
	}

	if a.AuthFile != "" {
		auths, err := LoadDockerConfig(a.AuthFile)
		if err != nil {
			return nil, nil, fmt.Errorf("auth file %s: %w", a.AuthFile, err)
		}
		chain = append(chain, fileKeychain{auths: auths})
		order = append(order, fmt.Sprintf("auth file %s (%d registr%s)", a.AuthFile, len(auths), plural(len(auths))))
	}

	// Podman and CRI-O keep credentials somewhere Docker's keychain does not
	// look, so those paths are searched explicitly rather than left to chance.
	for _, p := range podmanAuthPaths() {
		auths, err := LoadDockerConfig(p)
		if err != nil && !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("invalid ambient registry credential file: %w", err)
		}
		if len(auths) == 0 {
			continue
		}
		chain = append(chain, fileKeychain{auths: auths})
		order = append(order, fmt.Sprintf("%s (%d registr%s)", p, len(auths), plural(len(auths))))
	}

	// The Docker keychain last, because it also resolves credential helpers —
	// ECR, GCR, ACR — which is the slowest step and the one most likely to
	// prompt or shell out.
	chain = append(chain, authn.DefaultKeychain)
	order = append(order, "docker config and credential helpers")

	chain = append(chain, anonymousKeychain{})
	order = append(order, "anonymous")

	return authn.NewMultiKeychain(chain...), order, nil
}

// podmanAuthPaths are where Podman, Buildah and CRI-O keep credentials.
func podmanAuthPaths() []string {
	var out []string
	if p := os.Getenv("REGISTRY_AUTH_FILE"); p != "" {
		out = append(out, p)
	}
	if run := os.Getenv("XDG_RUNTIME_DIR"); run != "" {
		out = append(out, filepath.Join(run, "containers", "auth.json"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out, filepath.Join(home, ".config", "containers", "auth.json"))
	}
	return out
}

// LoadDockerConfig reads a Docker config.json or Podman auth.json. Both use the
// same "auths" shape, which is why one reader serves both.
func LoadDockerConfig(path string) (map[string]authn.AuthConfig, error) {
	raw, err := readCredentials(path)
	if err != nil {
		return nil, err
	}
	return parseDockerConfig(raw)
}

func parseDockerConfig(raw []byte) (map[string]authn.AuthConfig, error) {
	var cfg struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			Username      string `json:"username"`
			Password      string `json:"password"`
			IdentityToken string `json:"identitytoken"`
			RegistryToken string `json:"registrytoken"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("invalid Docker or Podman credential JSON")
	}

	out := map[string]authn.AuthConfig{}
	for host, entry := range cfg.Auths {
		ac := authn.AuthConfig{
			Username:      entry.Username,
			Password:      entry.Password,
			IdentityToken: entry.IdentityToken,
			RegistryToken: entry.RegistryToken,
		}
		// The "auth" field is base64 of user:password, and it is what most
		// tools actually write.
		if entry.Auth != "" {
			decoded, err := base64.StdEncoding.DecodeString(entry.Auth)
			if err != nil {
				return nil, fmt.Errorf("registry auth field is not valid base64")
			}
			user, pass, ok := strings.Cut(string(decoded), ":")
			if !ok {
				return nil, fmt.Errorf("registry auth field is not user:password")
			}
			if ac.Username == "" {
				ac.Username = user
			}
			if ac.Password == "" {
				ac.Password = pass
			}
		}
		if ac == (authn.AuthConfig{}) {
			continue // an entry with no credentials in it helps nobody
		}
		scope, err := credentialScope(host)
		if err != nil {
			return nil, err
		}
		if existing, ok := out[scope]; ok && existing != ac {
			return nil, fmt.Errorf("ambiguous registry credentials")
		}
		out[scope] = ac
	}
	return out, nil
}

// LoadPullSecret reads a Kubernetes image pull secret. It accepts a Secret
// object in JSON or YAML — which is what `kubectl get secret -o yaml` gives
// you — or the bare .dockerconfigjson payload, because both turn up in
// practice and making someone extract one from the other is busywork.
func LoadPullSecret(path string) (map[string]authn.AuthConfig, error) {
	raw, err := readCredentials(path)
	if err != nil {
		return nil, err
	}

	// A bare docker config is the simplest case.
	if auths, err := parseDockerConfig(raw); err == nil && len(auths) > 0 {
		return auths, nil
	}

	// Otherwise it should be a Secret. YAML is converted to JSON first, so one
	// decoder handles both.
	jsonRaw, err := yaml.YAMLToJSONStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid dockerconfigjson or Kubernetes secret YAML")
	}
	var secret struct {
		Kind       string            `json:"kind"`
		Type       string            `json:"type"`
		Data       map[string]string `json:"data"`
		StringData map[string]string `json:"stringData"`
	}
	if err := json.Unmarshal(jsonRaw, &secret); err != nil {
		return nil, fmt.Errorf("invalid Kubernetes secret")
	}

	for _, key := range []string{".dockerconfigjson", ".dockercfg"} {
		if v, ok := secret.StringData[key]; ok {
			return parseDockerConfig([]byte(v))
		}
		if v, ok := secret.Data[key]; ok {
			decoded, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("secret field %s is not valid base64", key)
			}
			return parseDockerConfig(decoded)
		}
	}
	return nil, fmt.Errorf("secret contains no .dockerconfigjson: is it type kubernetes.io/dockerconfigjson?")
}

// Normalize reduces the many spellings of a registry to one key. Docker Hub
// alone appears as docker.io, index.docker.io, registry-1.docker.io and
// https://index.docker.io/v1/, and a credential filed under one of them has to
// be found when the image names another.
func Normalize(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	h = strings.TrimSuffix(h, "/")
	h = strings.TrimSuffix(h, "/v1")
	h = strings.TrimSuffix(h, "/v2")
	h = strings.TrimSuffix(h, "/")
	// A path after the host (a project or namespace) is not part of the
	// registry identity for credential purposes.
	if i := strings.Index(h, "/"); i > 0 {
		h = h[:i]
	}
	switch h {
	case "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return "index.docker.io"
	}
	return h
}

// fileKeychain resolves credentials from a parsed auth file.
type fileKeychain struct {
	auths map[string]authn.AuthConfig
}

func (k fileKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	host := target.RegistryStr()
	suffix := strings.TrimPrefix(target.String(), host)
	if suffix != "" && !strings.HasPrefix(suffix, "/") {
		return nil, fmt.Errorf("invalid credential target")
	}
	scope := Normalize(strings.ToLower(host)) + suffix
	for {
		if ac, ok := k.auths[scope]; ok {
			return authn.FromConfig(ac), nil
		}
		i := strings.LastIndexByte(scope, '/')
		if i < 0 {
			break
		}
		scope = scope[:i]
	}
	// No entry for this registry is not an error: the next keychain in the
	// chain gets its turn.
	return authn.Anonymous, nil
}

// staticKeychain answers with the same credentials for every registry, which
// is what an explicit --username or --token means.
type staticKeychain struct {
	cfg authn.AuthConfig
}

func (k staticKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	cfg := k.cfg
	return authn.FromConfig(cfg), nil
}

type anonymousKeychain struct{}

func (anonymousKeychain) Resolve(authn.Resource) (authn.Authenticator, error) {
	return authn.Anonymous, nil
}

// Redact is used wherever a credential might otherwise be printed.
func Redact(s string) string {
	if s == "" {
		return ""
	}
	return "[redacted]"
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
