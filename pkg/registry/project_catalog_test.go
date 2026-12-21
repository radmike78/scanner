package registry

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type catalogTransport func(*http.Request) (*http.Response, error)

func (f catalogTransport) RoundTrip(q *http.Request) (*http.Response, error) { return f(q) }

func TestScopedProviderCatalogs(t *testing.T) {
	for _, provider := range []string{"nexus", "artifactory", "dockerhub", "gar"} {
		t.Run(provider, func(t *testing.T) {
			root := t.TempDir()
			c := Connection{Tenant: "local", ID: "samples", Host: "registry.test", Catalog: true, CatalogHost: "metadata.test:9443", CatalogAPI: provider,
				Credential: root + "/reader", CatalogCredential: root + "/list", CatalogProject: "docker", Repositories: []string{"team"}, Rate: 50, Page: 1, Interval: 60}
			switch provider {
			case "dockerhub":
				c.CatalogHost, c.Host, c.CatalogProject = "hub.docker.com", "registry-1.docker.io", ""
			case "gar":
				c.CatalogHost, c.Host, c.CatalogProject = "artifactregistry.googleapis.com", "west2-docker.pkg.dev", ""
				c.Repositories = []string{"team/current"}
			}
			write := func(path string, a credential) {
				b, err := json.Marshal(a)
				if err != nil || os.WriteFile(path, b, 0600) != nil {
					t.Fatal("credential setup")
				}
			}
			auth := credential{CatalogAPI: provider, Host: c.CatalogHost, Token: "catalog"}
			if provider == "nexus" {
				auth.Username, auth.Password, auth.Token = "reader", "catalog", ""
			}
			write(c.Credential, credential{Host: c.Host, Token: "separate"})
			write(c.CatalogCredential, auth)
			const cursor = "a/+=&id=9"
			var mode string
			var calls int
			tr := catalogTransport(func(q *http.Request) (*http.Response, error) {
				calls++
				if q.URL.Host != c.CatalogHost || q.URL.Scheme != "https" || q.Method != "GET" {
					t.Fatal("wrong origin")
				}
				if provider == "nexus" {
					u, p, ok := q.BasicAuth()
					if !ok || u != "reader" || p != "catalog" {
						t.Fatal("expected catalog login")
					}
				} else if q.Header.Get("Authorization") != "Bearer catalog" {
					t.Fatal("incorrect bearer scope")
				}
				query := q.URL.Query()
				second := calls > 1
				if calls > 2 {
					t.Fatal("unexpected continuation")
				}
				path := q.URL.Path
				body := ""
				switch provider {
				case "nexus":
					if path != "/service/rest/v1/components" || query.Get("repository") != "docker" || second != (query.Get("continuationToken") == cursor) {
						t.Fatal("wrong Nexus scope")
					}
					body = `{"items":[{"name":"other/app","format":"docker","repository":"docker","version":"v2"},{"name":"team/app","format":"docker","repository":"docker","version":"v1"}],"continuationToken":"` + cursor + `"}`
					if second {
						body = `{"items":[{"name":"team/app","format":"docker","repository":"docker","version":"v2"},{"name":"team/ui","format":"docker","repository":"docker","version":"v3"}]}`
					}
				case "artifactory":
					if path != "/artifactory/api/docker/docker/v2/_catalog" || query.Get("n") != "1" || second != (query.Get("last") == "team/app") {
						t.Fatal("wrong Artifactory scope")
					}
					body = `{"repositories":["team/app"]}`
					if second {
						body = `{"repositories":[]}`
					}
				case "dockerhub":
					if path != "/v2/namespaces/team/repositories" || query.Get("page_size") != "1" || query.Get("page") != fmt.Sprint(calls) {
						t.Fatal("wrong Hub scope")
					}
					body = `{"count":2,"results":[{"name":"app","namespace":"team"}],"next":"https://foreign.test/ignored"}`
					if second {
						body = `{"count":2,"results":[{"name":"ui","namespace":"team"}],"next":null}`
					}
				case "gar":
					if path != "/v1/projects/team/locations/west2/repositories/current/dockerImages" || query.Get("pageSize") != "1" || second != (query.Get("pageToken") == cursor) {
						t.Fatal("wrong GAR scope")
					}
					body = `{"dockerImages":[{"uri":"west2-docker.pkg.dev/team/current/app@sha256:` + strings.Repeat("1", 64) + `"}],"nextPageToken":"` + cursor + `"}`
					if second {
						body = `{"dockerImages":[{"uri":"west2-docker.pkg.dev/team/current/ui@sha256:` + strings.Repeat("2", 64) + `"}]}`
					}
				}
				status := 200
				if second {
					switch mode {
					case "revoke":
						status = 401
					case "deny":
						status = 403
					case "invalid":
						body = "{}"
					case "repeat":
						body = strings.ReplaceAll(strings.ReplaceAll(body, "ui", "app"), strings.Repeat("2", 64), strings.Repeat("1", 64))
						body = strings.ReplaceAll(body, "v3", "v2")
						if provider == "artifactory" {
							body = `{"repositories":["team/app"]}`
						}
					}
				}
				return &http.Response{Header: http.Header{}, StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			read := func(ctx context.Context) ([]string, string) {
				calls = 0
				r, err := c.connect()
				if err != nil {
					t.Fatal(err)
				}
				r.client.Transport = tr
				names, state := r.vendorRepositories(ctx)
				if r.auth.Token != "separate" || r.policy.Host != c.Host || r.remaining != 256-calls {
					t.Fatal("credential or budget escaped")
				}
				return names, state
			}
			expected := c.Repositories[0] + "/app"
			if provider != "artifactory" {
				expected += "," + c.Repositories[0] + "/ui"
			}
			if ns, state := read(t.Context()); state != "" || strings.Join(ns, ",") != expected || calls != 2 {
				t.Fatal(ns, state)
			}
			for op, want := range map[string]string{"deny": "forbidden", "revoke": "authentication_failed", "invalid": incomplete, "repeat": incomplete} {
				mode = op
				if ns, state := read(t.Context()); state != want || len(ns) != 0 || calls != 2 {
					t.Fatal(op, ns, state)
				}
			}
			auth.Host = c.Host
			write(c.CatalogCredential, auth)
			if _, state := read(t.Context()); state != "configuration_error" || calls > 0 {
				t.Fatal("unbound credential")
			}
			c.CatalogHost = "foreign.test/path"
			if c.Valid() {
				t.Fatal("path accepted")
			}
		})
	}
}

func TestECRPrivateTenantCatalog(t *testing.T) {
	root := t.TempDir()
	c := Connection{ID: "one", Tenant: "local", Host: "123456789012.dkr.ecr.us-west-2.amazonaws.com", Catalog: true, CatalogAPI: "ecr", CatalogHost: "api.ecr.us-west-2.amazonaws.com", CatalogCredential: root + "/list", Credential: root + "/reader", Repositories: []string{"team"}, Page: 1, Rate: 50, Interval: 60}
	write := func(p string, v any) {
		b, e := json.Marshal(v)
		if e != nil || os.WriteFile(p, b, 0600) != nil {
			t.Fatal("setup")
		}
	}
	write(c.Credential, credential{Host: c.Host, Token: "separate"})
	login := ecrListing{Host: c.CatalogHost, Registry: c.Host, API: "ecr", Expires: time.Now().Add(time.Hour), AccessKey: "example", Secret: "temporary", Token: "session"}
	calls := 0
	mode := ""
	round := catalogTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		raw, err := io.ReadAll(req.Body)
		if err != nil || calls > 2 || req.Method != "POST" || req.URL.String() != "https://"+c.CatalogHost+"/" ||
			!strings.Contains(req.Header.Get("Authorization"), "/us-west-2/ecr/aws4_request") || req.Header.Get("X-Amz-Security-Token") != "session" ||
			req.Header.Get("X-Amz-Target") != "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories" ||
			!strings.Contains(string(raw), `"registryId":"123456789012"`) || strings.Contains(string(raw), "nextToken") != (calls == 2) {
			t.Fatal("incorrect ECR request")
		}
		body := fmt.Sprintf(`{"repositories":[{"registryId":"123456789012","repositoryName":"team/app","repositoryUri":"%s/team/app"}],"nextToken":"opaque"}`, c.Host)
		status := 200
		if calls == 2 {
			if mode == "deny" {
				status = 403
			}
			if mode == "foreign" {
				body = strings.ReplaceAll(body, "123456789012", "999999999999")
			}
			if mode == "" {
				body = fmt.Sprintf(`{"repositories":[{"registryId":"123456789012","repositoryName":"other/app","repositoryUri":"%s/other/app"}]}`, c.Host)
			}
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	probe := func(login ecrListing) ([]string, string) {
		calls = 0
		write(c.CatalogCredential, login)
		r, err := c.connect()
		if err != nil {
			t.Fatal(err)
		}
		r.client.Transport = round
		return r.vendorRepositories(t.Context())
	}
	if names, state := probe(login); state != "" || len(names) != 1 || names[0] != "team/app" || calls != 2 {
		t.Fatal(names, state)
	}
	for k, want := range map[string]string{"deny": "forbidden", "duplicate": incomplete, "foreign": incomplete} {
		mode = k
		if names, state := probe(login); state != want || len(names) != 0 {
			t.Fatal(k, state)
		}
	}
	for _, mutate := range []func(*ecrListing){func(x *ecrListing) { x.Host = c.Host }, func(x *ecrListing) { x.Registry = "other.test" }, func(x *ecrListing) { x.Token = "" }, func(x *ecrListing) { x.Expires = time.Now().Add(-time.Second) }} {
		bad := login
		mutate(&bad)
		if _, state := probe(bad); state != "configuration_error" || calls != 0 {
			t.Fatal("untrusted session")
		}
	}
}
