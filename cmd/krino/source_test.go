package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/integrate"
)

// connectHub connects the stand-in for GitHub as a source repository,
// the way an administrator would.
func connectHub(t *testing.T, file, api string) {
	t.Helper()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := integrate.Integration{Name: "shop", Kind: integrate.KindGitHub, Endpoint: api, Added: time.Now().UTC(),
		Settings: map[string]string{"repository": "acme/app", "files": "requirements.txt, web/package.json"},
		Secrets:  map[string]string{"token": "file:" + token}}
	if _, err := sourceOf(in); err != nil {
		t.Fatal(err)
	}
	if err := integrationStore(file).Put(in); err != nil {
		t.Fatal(err)
	}
}

// A connection that could send the token somewhere it should not go, or
// change a file Krino does not change, is refused when it is made.
func TestASourceRepositoryIsCheckedWhenItIsConnected(t *testing.T) {
	ok := integrate.Integration{Name: "shop", Kind: integrate.KindGitHub, Settings: map[string]string{"repository": "acme/app", "files": "requirements.txt"}}
	if _, err := sourceOf(ok); err != nil {
		t.Fatal(err)
	}
	for why, change := range map[string]func(*integrate.Integration){
		"plain HTTP":              func(in *integrate.Integration) { in.Endpoint = "http://github.example.com/api/v3" },
		"a name in the address":   func(in *integrate.Integration) { in.Endpoint = "https://user:pw@github.example.com" },
		"not a repository":        func(in *integrate.Integration) { in.Settings["repository"] = "acme" },
		"a file Krino leaves":     func(in *integrate.Integration) { in.Settings["files"] = "Dockerfile" },
		"a path out of the tree":  func(in *integrate.Integration) { in.Settings["files"] = "../requirements.txt" },
		"no files":                func(in *integrate.Integration) { in.Settings["files"] = " , " },
		"a branch that is a flag": func(in *integrate.Integration) { in.Settings["base_branch"] = "--force" },
		"draft that is not yes":   func(in *integrate.Integration) { in.Settings["draft"] = "maybe" },
	} {
		in := ok
		in.Settings = map[string]string{"repository": "acme/app", "files": "requirements.txt"}
		change(&in)
		if _, err := sourceOf(in); err == nil {
			t.Errorf("%s was accepted", why)
		}
	}
}

// From a terminal the same connection is named with --repository.
func TestFixLibrariesUsesAConnectedRepository(t *testing.T) {
	h := &hub{}
	api := h.serve(t)
	file := filepath.Join(t.TempDir(), "integrations.json")
	connectHub(t, file, api)
	var out bytes.Buffer
	if err := fixLibraries([]string{"--bundle", libBundle(t), "--repository", "shop", "--integrations", file, "--dry-run"}, &out); err != nil {
		t.Fatal(err)
	}
	if h.wrote() || !strings.Contains(out.String(), "This would open a pull request against acme/app (main)") {
		t.Fatalf("a dry run: wrote=%v\n%s", h.wrote(), out.String())
	}
	out.Reset()
	if err := fixLibraries([]string{"--bundle", libBundle(t), "--repository", "shop", "--integrations", file}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Opened https://github.example/acme/app/pull/7") {
		t.Fatalf("output:\n%s", out.String())
	}
	// A connection brings its own files and token: none is given beside it.
	if err := fixLibraries([]string{"--bundle", libBundle(t), "--repository", "shop", "--file", "requirements.txt"}, io.Discard); err == nil {
		t.Fatal("--file was accepted beside --repository")
	}
}
