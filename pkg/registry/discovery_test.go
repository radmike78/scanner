package registry

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	distribution "github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestAuthorizedDistribution(t *testing.T) {
	store := distribution.New(distribution.Logger(log.New(io.Discard, "", 0)))
	var revoked atomic.Bool
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "reader" || p != "temporary" && !revoked.Load() || p != "rotated" && revoked.Load() {
			w.WriteHeader(401)
			return
		}
		if mode.Load() == 1 && r.URL.Path == "/v2/_catalog" {
			w.WriteHeader(403)
			return
		}
		if mode.Load() == 2 {
			http.Redirect(w, r, "https://invalid.example/", 302)
			return
		}
		store.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	dir := t.TempDir()
	policy := Connection{ID: "lab", Tenant: "blue", Host: host, Credential: dir + "/login", CA: dir + "/ca", Catalog: true, Repositories: []string{"team"}, Rate: 50, Page: 20, Interval: 60}
	if err := os.WriteFile(policy.CA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	rotate := func(s string) {
		raw, err := json.Marshal(credential{Host: host, Username: "reader", Password: s})
		if err != nil || os.WriteFile(policy.Credential, raw, 0600) != nil {
			t.Fatal("credential setup")
		}
	}
	rotate("temporary")
	seed := func(repository, tag, arch string) {
		ref, e := name.NewTag(host+"/"+repository+":"+tag, name.StrictValidation)
		if e != nil {
			t.Fatal(e)
		}
		image, e := mutate.ConfigFile(empty.Image, &v1.ConfigFile{OS: "linux", Architecture: arch, RootFS: v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{}}})
		if e != nil {
			t.Fatal(e)
		}
		if e = remote.Write(ref, image, remote.WithAuth(&authn.Basic{Username: "reader", Password: "temporary"}), remote.WithTransport(server.Client().Transport)); e != nil {
			t.Fatal(e)
		}
	}
	seed("team/api", "a", "amd64")
	seed("team/api", "b", "amd64")
	seed("team/api", "c", "arm64")
	seed("outside/private", "a", "amd64")
	result := policy.Discover(t.Context())
	if result.State != "connected" || len(result.Repositories) != 1 || len(result.Repositories[0].Images) != 3 {
		t.Fatalf("unexpected discovery %+v", result)
	}
	images := result.Repositories[0].Images
	if images[0].Digest != images[1].Digest || images[0].Platform != "linux/amd64" || images[2].Platform != "linux/arm64" {
		t.Fatal(images)
	}
	t.Logf("authenticated disposable OCI registry, selected scope only: %+v", images)
	seed("team/api", "a", "arm64")
	mode.Store(1)
	if policy.Discover(t.Context()).State != "forbidden" {
		t.Fatal("catalog permission")
	}
	policy.Catalog = false
	policy.Repositories = []string{"team/api"}
	policy.Page = 2
	result = policy.Discover(t.Context())
	if result.State != "connected" || len(result.Repositories[0].Images) != 3 || result.Repositories[0].Images[0].Digest != images[2].Digest {
		t.Fatal("manual tag pagination or changed digest", result)
	}
	revoked.Store(true)
	if policy.Discover(t.Context()).State != "authentication_failed" {
		t.Fatal("revocation")
	}
	rotate("rotated")
	if policy.Discover(t.Context()).State != "connected" {
		t.Fatal("rotation")
	}
	mode.Store(2)
	if policy.Discover(t.Context()).State != "incomplete" {
		t.Fatal("redirect")
	}
	policy.CA = ""
	if policy.Discover(t.Context()).State != "unavailable" {
		t.Fatal("untrusted CA")
	}
}
func TestCatalogPagination(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("last") {
		case "":
			fmt.Fprint(w, `{"repositories":["alpha","beta"]}`)
		case "beta":
			fmt.Fprint(w, `{"repositories":["gamma"]}`)
		default:
			t.Error("wrong cursor")
		}
	}))
	defer s.Close()
	c := Connection{ID: "lab", Tenant: "blue", Host: strings.TrimPrefix(s.URL, "https://"), Rate: 50, Interval: 60, Page: 2, Repositories: []string{"alpha"}}
	r, e := c.connect()
	if e != nil {
		t.Fatal(e)
	}
	r.client = s.Client()
	a, state := r.list(t.Context(), "")
	if state != "" || strings.Join(a, ",") != "alpha,beta,gamma" {
		t.Fatal(a, state)
	}
	for _, bad := range []string{"a/../b", "a?x", "/other", "a%2fb", "alpha//beta"} {
		c.Repositories = []string{bad}
		if c.Valid() {
			t.Fatal(bad)
		}
	}
}
