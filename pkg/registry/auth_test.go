package registry

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func resolve(t *testing.T, k authn.Keychain, ref string) authn.AuthConfig {
	t.Helper()
	r, err := name.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	a, err := k.Resolve(r.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := a.Authorization()
	if err != nil {
		t.Fatal(err)
	}
	return *cfg
}

func TestTheBase64AuthFieldIsWhatMostToolsActuallyWrite(t *testing.T) {
	path := write(t, "config.json", `{"auths":{"registry.example.com":{"auth":"`+b64("robot:hunter2")+`"}}}`)
	auths, err := LoadDockerConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	got := auths["registry.example.com"]
	if got.Username != "robot" || got.Password != "hunter2" {
		t.Fatalf("credentials = %+v", got)
	}
}

func TestDockerHubsManySpellingsResolveToOneRegistry(t *testing.T) {
	for _, spelling := range []string{
		"https://index.docker.io/v1/", "index.docker.io", "docker.io",
		"registry-1.docker.io", "registry.hub.docker.com",
	} {
		if got := Normalize(spelling); got != "index.docker.io" {
			t.Errorf("Normalize(%q) = %q, want index.docker.io", spelling, got)
		}
	}
	// A project path is not part of the registry's identity.
	if got := Normalize("quay.io/acme"); got != "quay.io" {
		t.Errorf("Normalize(quay.io/acme) = %q", got)
	}
	// A port is.
	if got := Normalize("registry.internal:5000"); got != "registry.internal:5000" {
		t.Errorf("Normalize dropped the port: %q", got)
	}
}

func TestCredentialsFiledUnderOneSpellingAreFoundUnderAnother(t *testing.T) {
	path := write(t, "config.json", `{"auths":{"https://index.docker.io/v1/":{"auth":"`+b64("me:secret")+`"}}}`)
	auth := Auth{AuthFile: path}
	k, _, err := auth.Keychain()
	if err != nil {
		t.Fatal(err)
	}
	got := resolve(t, k, "alpine:3.20") // names docker.io implicitly
	if got.Username != "me" || got.Password != "secret" {
		t.Fatalf("credentials = %+v, want the docker.io entry found", got)
	}
}

func TestAKubernetesPullSecretIsReadAsKubectlPrintsIt(t *testing.T) {
	inner := `{"auths":{"quay.io":{"auth":"` + b64("svc:tok") + `"}}}`
	yamlSecret := `apiVersion: v1
kind: Secret
metadata:
  name: regcred
  namespace: payments
type: kubernetes.io/dockerconfigjson
data:
  .dockerconfigjson: ` + b64(inner) + `
`
	auths, err := LoadPullSecret(write(t, "secret.yaml", yamlSecret))
	if err != nil {
		t.Fatal(err)
	}
	if got := auths["quay.io"]; got.Username != "svc" || got.Password != "tok" {
		t.Fatalf("credentials = %+v", got)
	}
}

func TestAPullSecretIsAlsoAcceptedAsJSONOrAsTheBarePayload(t *testing.T) {
	inner := `{"auths":{"ghcr.io":{"auth":"` + b64("u:p") + `"}}}`

	jsonSecret := `{"apiVersion":"v1","kind":"Secret","type":"kubernetes.io/dockerconfigjson","data":{".dockerconfigjson":"` + b64(inner) + `"}}`
	if auths, err := LoadPullSecret(write(t, "secret.json", jsonSecret)); err != nil || auths["ghcr.io"].Username != "u" {
		t.Fatalf("json secret: %v %+v", err, auths)
	}
	if auths, err := LoadPullSecret(write(t, "bare.json", inner)); err != nil || auths["ghcr.io"].Username != "u" {
		t.Fatalf("bare dockerconfigjson: %v %+v", err, auths)
	}
	// stringData is what people hand-write.
	stringSecret := "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/dockerconfigjson\nstringData:\n  .dockerconfigjson: '" + inner + "'\n"
	if auths, err := LoadPullSecret(write(t, "string.yaml", stringSecret)); err != nil || auths["ghcr.io"].Username != "u" {
		t.Fatalf("stringData secret: %v %+v", err, auths)
	}
}

func TestAWrongFileSaysWhatIsWrongWithIt(t *testing.T) {
	_, err := LoadPullSecret(write(t, "other.yaml", "apiVersion: v1\nkind: ConfigMap\ndata:\n  foo: bar\n"))
	if err == nil || !strings.Contains(err.Error(), "dockerconfigjson") {
		t.Fatalf("error = %v, want it to name what is missing", err)
	}
	if _, err := LoadDockerConfig(write(t, "junk.json", "this is not json")); err == nil {
		t.Fatal("a non-config file was accepted")
	}
}

func TestExplicitCredentialsWinOverFiles(t *testing.T) {
	path := write(t, "config.json", `{"auths":{"quay.io":{"auth":"`+b64("fromfile:pw")+`"}}}`)
	k, order, err := Auth{Username: "explicit", Password: "pw2", AuthFile: path}.Keychain()
	if err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, k, "quay.io/acme/app:1"); got.Username != "explicit" {
		t.Fatalf("username = %q, want the explicit flag to win", got.Username)
	}
	if len(order) == 0 || !strings.Contains(order[0], "explicit") {
		t.Fatalf("order = %v, want the winning source reported first", order)
	}
}

func TestAnonymousIsExplicitAndSkipsStoredCredentials(t *testing.T) {
	path := write(t, "config.json", `{"auths":{"quay.io":{"auth":"`+b64("me:secret")+`"}}}`)
	k, order, err := Auth{Anonymous: true, AuthFile: path}.Keychain()
	if err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, k, "quay.io/acme/app:1"); got.Username != "" || got.Password != "" {
		t.Fatalf("credentials = %+v, want none: --anonymous exists to ignore stale credentials", got)
	}
	if len(order) != 1 || !strings.Contains(order[0], "forced") {
		t.Fatalf("order = %v", order)
	}
}

func TestARegistryWithNoEntryFallsThroughRatherThanFailing(t *testing.T) {
	path := write(t, "config.json", `{"auths":{"quay.io":{"auth":"`+b64("me:secret")+`"}}}`)
	k, _, err := Auth{AuthFile: path}.Keychain()
	if err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, k, "some-other-registry.example.com/app:1"); got.Username != "" {
		t.Fatalf("credentials = %+v, want the chain to fall through to anonymous", got)
	}
}

func TestPodmanCredentialsAreFoundWhereDockersKeychainDoesNotLook(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(authPath, []byte(`{"auths":{"registry.internal:5000":{"auth":"`+b64("podman:pw")+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_AUTH_FILE", authPath)

	k, order, err := Auth{}.Keychain()
	if err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, k, "registry.internal:5000/app:1"); got.Username != "podman" {
		t.Fatalf("credentials = %+v, want Podman's auth.json honoured", got)
	}
	if !strings.Contains(strings.Join(order, " "), authPath) {
		t.Fatalf("order = %v, want the file named so a wrong account is a quick diagnosis", order)
	}
}

func TestRedactionKeepsSecretsOutOfOutput(t *testing.T) {
	if Redact("hunter2") != "[redacted]" {
		t.Fatal("a password was not redacted")
	}
	if Redact("") != "" {
		t.Fatal("an empty value was reported as redacted, which implies a secret exists")
	}
}
