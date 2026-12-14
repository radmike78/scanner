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

func TestSecretPublication(t *testing.T) {
	root := t.TempDir()
	s := Store{Path: filepath.Join(root, "config", "integrations.json")}
	good := Integration{Name: "lab", Kind: KindKubernetes, Endpoint: "https://lab.invalid"}
	for _, tc := range []struct{ name, role, endpoint, body string }{
		{"../outside", "token", good.Endpoint, "fixture"},
		{"lab", "../token", good.Endpoint, "fixture"},
		{"lab", "password", good.Endpoint, "fixture"},
		{"lab", "token", "", "fixture"},
		{"lab", "token", good.Endpoint, " "},
		{"lab", "token", good.Endpoint, "abc\x00"},
		{"lab", "token", good.Endpoint, strings.Repeat("x", maxSecret+1)},
	} {
		in := good
		in.Name, in.Endpoint = tc.name, tc.endpoint
		if err := s.PutWithSecret(in, tc.role, strings.NewReader(tc.body)); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if _, err := os.Stat(filepath.Dir(s.Path)); !os.IsNotExist(err) {
		t.Fatal("rejected input wrote files")
	}
	var prior string
	for _, value := range []string{"fixture-one", "fixture-two"} {
		if err := s.PutWithSecret(good, "token", strings.NewReader(value+"\n")); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get("lab")
		if err != nil {
			t.Fatal(err)
		}
		ref := got.Secrets["token"]
		if ref == prior || !filepath.IsAbs(strings.TrimPrefix(ref, "file:")) {
			t.Fatal("credential not rotated")
		}
		if v, err := got.Secret("token"); err != nil || v != value {
			t.Fatal("incorrect credential")
		}
		if prior != "" {
			if v, err := ResolveSecret(prior); err != nil || v != "fixture-one" {
				t.Fatal("prior reference overwritten")
			}
		}
		prior = ref
		raw, err := os.ReadFile(s.Path)
		if err != nil || strings.Contains(string(raw), value) {
			t.Fatal("credential in configuration")
		}
	}
	if err := os.WriteFile(s.Path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.PutWithSecret(good, "token", strings.NewReader("another")); err == nil {
		t.Fatal("replaced corrupt config")
	}
	files, err := os.ReadDir(filepath.Join(filepath.Dir(s.Path), "secrets"))
	if err != nil || len(files) != 2 {
		t.Fatal("credential left behind on failed publication")
	}
}

func TestRejectUnsafeCredentials(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	s := Store{Path: filepath.Join(root, "integrations.json")}
	in := Integration{Name: "test", Kind: KindKubernetes, Endpoint: "https://lab.invalid"}
	if err := os.Symlink(other, filepath.Join(root, "secrets")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutWithSecret(in, "token", strings.NewReader("fixture")); err == nil {
		t.Fatal("followed directory symlink")
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
		t.Fatal("wrote outside store")
	}
	in.Settings = map[string]string{"token": "fixture"}
	if err := s.Put(in); err == nil {
		t.Fatal("accepted plaintext credential setting")
	}
	for _, value := range []string{"\n", strings.Repeat("a", maxSecret+1)} {
		path := filepath.Join(other, "credential")
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveSecret("file:" + path); err == nil {
			t.Fatal("accepted invalid credential file")
		}
	}
}
