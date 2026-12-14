package registry

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/radmike78/scanner/internal/fileguard"
)

const maxCredentialBytes = 4 << 20

func readCredentials(path string) ([]byte, error) {
	return fileguard.Read(path, maxCredentialBytes, true)
}

// Unlike Normalize, this key preserves a repository or namespace restriction.
// Never include the original string in an error. It can contain credentials.
func credentialScope(value string) (string, error) {
	invalid := errors.New("invalid registry credential scope")
	if strings.ContainsAny(value, "?#%\\") || strings.TrimSpace(value) != value {
		return "", invalid
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", invalid
		}
	}
	host := Normalize(strings.ToLower(u.Host))
	if host == "index.docker.io" && (u.Path == "/v1/" || u.Path == "/v2/") {
		return host, nil
	}
	prefix := strings.TrimSuffix(u.Path, "/")
	if prefix != "" {
		if _, err := name.NewRepository(host+prefix, name.StrictValidation); err != nil {
			return "", invalid
		}
		for part := range strings.SplitSeq(strings.TrimPrefix(prefix, "/"), "/") {
			if part == "" || part == "." || part == ".." {
				return "", invalid
			}
		}
	}
	return host + prefix, nil
}

// KeychainFor confines explicit CLI credentials to the requested registry.
// Unverified transports must be explicitly anonymous and skip ambient helpers.
func (a Auth) KeychainFor(ref string, skipTLS bool) (authn.Keychain, []string, error) {
	target, err := name.ParseReference(ref)
	if err != nil {
		return nil, nil, errors.New("invalid image reference")
	}
	if (skipTLS || target.Context().Registry.Scheme() != "https") && !a.Anonymous {
		return nil, nil, errors.New("unverified registry transport requires --anonymous or a verified HTTPS registry")
	}
	if a.Anonymous && (a.Username != "" || a.Password != "" || a.Token != "" || a.AuthFile != "" || a.PullSecret != "") {
		return nil, nil, errors.New("cannot combine anonymous mode with credentials")
	}
	k, order, err := a.Keychain()
	if err != nil {
		return nil, nil, err
	}
	return scopedKeychain{host: Normalize(target.Context().RegistryStr()), inner: k}, order, nil
}

type scopedKeychain struct {
	host  string
	inner authn.Keychain
}

func (k scopedKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	return k.ResolveContext(context.Background(), target)
}

func (k scopedKeychain) ResolveContext(ctx context.Context, target authn.Resource) (authn.Authenticator, error) {
	if Normalize(target.RegistryStr()) != k.host {
		return nil, errors.New("credential request outside selected registry")
	}
	return authn.Resolve(ctx, k.inner, target)
}
