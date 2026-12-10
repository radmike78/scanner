package integrate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// push writes a random image under each tag and returns its digest.
func push(t *testing.T, host, repo string, tags ...string) string {
	t.Helper()
	img, err := random.Image(256, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range tags {
		ref, _ := name.ParseReference(host + "/" + repo + ":" + tag)
		if err := remote.Write(ref, img); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := img.Digest()
	return d.String()
}

func localRegistry(t *testing.T, extra http.Handler) string {
	reg := registry.New()
	h := reg
	if extra != nil {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				extra.ServeHTTP(w, r)
				return
			}
			reg.ServeHTTP(w, r)
		})
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	// go-containerregistry talks plain HTTP to 127.0.0.1, as to localhost.
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestDiscoverWithTheCatalog(t *testing.T) {
	host := localRegistry(t, nil)
	old := harborScheme
	harborScheme = "http"
	t.Cleanup(func() { harborScheme = old })
	d1 := push(t, host, "team/web", "1.9", "latest")
	d2 := push(t, host, "team/web", "1.10")
	push(t, host, "team/web", "1.10-rc1", "sha256-abc.sig")
	push(t, host, "team/api", "2.0")
	push(t, host, "other/tool", "1.0")

	in := Integration{Name: "local", Kind: KindRegistry, Endpoint: host, Settings: map[string]string{
		"anonymous": "true", "repositories": "team/*", "max_tags": "4"}}
	d, err := Discover(context.Background(), in, []Integration{in}, Keychain(context.Background(), []Integration{in}))
	if err != nil {
		t.Fatal(err)
	}
	if d.Provider != ProviderCatalog || strings.Join(d.Repositories, ",") != "team/api,team/web" {
		t.Fatalf("%s %v", d.Provider, d.Repositories)
	}
	got := map[string]string{}
	for _, img := range d.Images {
		got[img.Repository+"@"+img.Digest] = strings.Join(img.Tags, ",")
	}
	// The newest four tags of team/web: latest, 1.10, 1.10-rc1, 1.9 (not
	// the signature tag); latest and 1.9 share a digest.
	if got[host+"/team/web@"+d1] != "1.9,latest" && got[host+"/team/web@"+d1] != "latest,1.9" {
		t.Errorf("1.9/latest: %v", got)
	}
	if got[host+"/team/web@"+d2] != "1.10" || len(d.Images) != 4 {
		t.Errorf("images: %v", got)
	}
	if len(d.Gaps) != 0 {
		t.Errorf("gaps: %v", d.Gaps)
	}
}

func TestDiscoverHarbor(t *testing.T) {
	var authed bool
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2.0/systeminfo":
			fmt.Fprint(w, `{"harbor_version":"v2.13.0"}`)
		case "/api/v2.0/projects":
			u, p, _ := r.BasicAuth()
			authed = u == "robot$shop+krino" && p == "s3cret"
			fmt.Fprint(w, `[{"name":"shop"}]`)
		case "/api/v2.0/projects/shop/repositories":
			fmt.Fprint(w, `[{"name":"shop/cart"}]`)
		default:
			http.NotFound(w, r)
		}
	})
	host := localRegistry(t, api)
	old := harborScheme
	harborScheme = "http"
	t.Cleanup(func() { harborScheme = old })
	push(t, host, "shop/cart", "3.1")
	in := Integration{Name: "harbor", Kind: KindRegistry, Endpoint: host,
		Settings: map[string]string{"username": "robot$shop+krino"}, Secrets: secretEnv(t, map[string]string{"password": "s3cret"})}
	d, err := Discover(context.Background(), in, nil, authn.NewMultiKeychain())
	if err != nil {
		t.Fatal(err)
	}
	if d.Provider != ProviderHarbor || !authed || len(d.Images) != 1 || d.Images[0].Tags[0] != "3.1" {
		t.Fatalf("%+v authed=%v", d, authed)
	}
}

func TestDockerHubAndGHCRListing(t *testing.T) {
	var loggedIn bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/users/login":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			loggedIn = b["username"] == "acmebot" && b["password"] == "dckr_pat_x"
			fmt.Fprint(w, `{"token":"jwt"}`)
		case r.URL.Path == "/v2/namespaces/acme/repositories" && r.Header.Get("Authorization") == "Bearer jwt":
			if r.URL.Query().Get("page") == "2" {
				fmt.Fprint(w, `{"next":"","results":[{"name":"api"}]}`)
				return
			}
			fmt.Fprintf(w, `{"next":"http://%s/v2/namespaces/acme/repositories?page=2","results":[{"name":"web"}]}`, r.Host)
		case r.URL.Path == "/orgs/someone/packages":
			http.Error(w, `{"message":"Not Found"}`, 404)
		case r.URL.Path == "/users/someone/packages" && r.Header.Get("Authorization") == "Bearer ghp_x":
			fmt.Fprint(w, `[{"name":"Tool"}]`)
		default:
			http.Error(w, r.URL.String(), 404)
		}
	}))
	defer srv.Close()
	oldHub, oldGH := dockerHubAPI, githubAPI
	dockerHubAPI, githubAPI = srv.URL, srv.URL
	t.Cleanup(func() { dockerHubAPI, githubAPI = oldHub, oldGH })

	hub := Integration{Kind: KindRegistry, Endpoint: "docker.io/acme", Settings: map[string]string{"username": "acmebot"}, Secrets: secretEnv(t, map[string]string{"password": "dckr_pat_x"})}
	repos, err := dockerHubRepos(context.Background(), hub, namespaceOf(hub, "acme"))
	if err != nil || !loggedIn || strings.Join(repos, ",") != "acme/web,acme/api" {
		t.Fatalf("hub: %v %v %v", repos, err, loggedIn)
	}
	gh := Integration{Kind: KindRegistry, Endpoint: "ghcr.io/someone", Settings: map[string]string{"username": "someone"}, Secrets: secretEnv(t, map[string]string{"password": "ghp_x"})}
	repos, err = ghcrRepos(context.Background(), gh, "someone")
	if err != nil || strings.Join(repos, ",") != "someone/tool" {
		t.Fatalf("ghcr: %v %v", repos, err)
	}
	if p := providerFor(context.Background(), gh, "ghcr.io"); p != ProviderGHCR {
		t.Errorf("ghcr provider %s", p)
	}
}

func TestECRDescribeRepositoriesIsSigned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") != "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories" ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") ||
			!strings.Contains(r.Header.Get("Authorization"), "/eu-west-1/ecr/aws4_request") {
			http.Error(w, "unsigned", 403)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if body["nextToken"] == "p2" {
			fmt.Fprint(w, `{"repositories":[{"repositoryName":"team/api"}]}`)
			return
		}
		fmt.Fprint(w, `{"repositories":[{"repositoryName":"team/web"}],"nextToken":"p2"}`)
	}))
	defer srv.Close()
	old := ecrAPIEndpoint
	ecrAPIEndpoint = func(string) string { return srv.URL + "/" }
	t.Cleanup(func() { ecrAPIEndpoint = old })
	in := Integration{Kind: KindRegistry, Endpoint: "123456789012.dkr.ecr.eu-west-1.amazonaws.com",
		Secrets: secretEnv(t, map[string]string{"access_key_id": "AKIDEXAMPLE", "secret_access_key": "secret"})}
	repos, err := ecrRepos(context.Background(), in, "123456789012.dkr.ecr.eu-west-1.amazonaws.com")
	if err != nil || strings.Join(repos, ",") != "team/web,team/api" {
		t.Fatalf("%v %v", repos, err)
	}
}

func TestTagOrderAndRepositoryGlobs(t *testing.T) {
	tags := []string{"1.2", "1.10", "1.9", "1.10-rc1", "latest", "dev", "sha256-ab.att"}
	if got := strings.Join(newestTags(tags, regexp.MustCompile(".*"), 4), ","); got != "latest,1.10,1.10-rc1,1.9" {
		t.Errorf("order: %s", got)
	}
	if got := strings.Join(newestTags(tags, regexp.MustCompile(`^(?:\d+\.\d+)$`), 10), ","); got != "1.10,1.9,1.2" {
		t.Errorf("filtered: %s", got)
	}
	repos := []string{"acme/web", "acme/team/api", "acme/team/deep/svc", "other/x"}
	if got := strings.Join(filterRepos(repos, "acme", []string{"acme/team/**"}), ","); got != "acme/team/api,acme/team/deep/svc" {
		t.Errorf("globs: %s", got)
	}
}

var _ v1.Hash
