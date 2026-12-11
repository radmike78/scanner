package integrate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretsAreReferencesNeverValues(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "integrations.json")}
	err := s.Put(Integration{Name: "prod", Kind: KindKubernetes, Endpoint: "https://k.example:6443",
		Secrets: map[string]string{"token": "eyJhbGciOiJSUzI1NiJ9.actual-token"}})
	if err == nil || !strings.Contains(err.Error(), "must be a reference") {
		t.Fatalf("a raw secret was accepted: %v", err)
	}
	if err := s.Put(Integration{Name: "prod", Kind: KindKubernetes, Endpoint: "https://k.example:6443",
		Secrets: map[string]string{"token": "env:PROD_TOKEN"}}); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(s.Path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("integrations file mode %o", fi.Mode().Perm())
	}
	got, err := s.Get("prod")
	if err != nil || got.Secrets["token"] != "env:PROD_TOKEN" {
		t.Fatalf("got %+v %v", got, err)
	}
	if err := s.Put(Integration{Name: "Bad Name", Kind: KindKubernetes}); err == nil {
		t.Error("an invalid name was accepted")
	}
	if err := s.Remove("prod"); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.List(); len(all) != 0 {
		t.Errorf("after remove: %v", all)
	}
}

func TestASecretFileOthersCanReadIsRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "token")
	if err := os.WriteFile(p, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Creation mode is filtered by the process umask.
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveSecret("file:" + p); err == nil || !strings.Contains(err.Error(), "readable by other users") {
		t.Errorf("err = %v", err)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := ResolveSecret("file:" + p); err != nil || v != "tok" {
		t.Errorf("v=%q err=%v", v, err)
	}
	t.Setenv("KRINO_TEST_SECRET", "s3cret")
	if v, _ := ResolveSecret("env:KRINO_TEST_SECRET"); v != "s3cret" {
		t.Errorf("env secret = %q", v)
	}
	if _, err := ResolveSecret("env:KRINO_TEST_UNSET_VAR"); err == nil {
		t.Error("an unset variable resolved")
	}
}

// The grant Krino prints must be read-only and must never include Secrets,
// whatever is added to ScanNeeds later.
func TestTheReaderRoleIsReadOnlyAndHasNoSecrets(t *testing.T) {
	role := ReaderClusterRole(true)
	for _, line := range strings.Split(role, "\n") {
		if strings.Contains(line, "verbs:") {
			for _, bad := range []string{"create", "update", "patch", "delete", "escalate", "bind", "impersonate", "*"} {
				if strings.Contains(line, bad) {
					t.Errorf("write verb %q in %q", bad, line)
				}
			}
		}
		if strings.Contains(line, "resources:") && strings.Contains(line, "secrets") {
			t.Errorf("secrets in %q", line)
		}
	}
	if strings.Contains(ReaderClusterRole(false), "rbac.authorization.k8s.io\"]") {
		t.Error("RBAC read included when not asked for")
	}
}
