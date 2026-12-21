package registry

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

// All endpoints in this test are intercepted in memory. No Azure connection,
// DNS lookup or token exchange takes place.
func TestAzureCatalog(t *testing.T) {
	root := t.TempDir()
	c := Connection{ID: "east", Tenant: "local", Host: "releases-abc123.azurecr.io", Catalog: true, CatalogAPI: "acr",
		CatalogCredential: root + "/list", Credential: root + "/reader", Repositories: []string{"team/app", "team/worker"}, Page: 4, Rate: 50, Interval: 60}
	if !c.Valid() {
		t.Fatal("expected valid policy")
	}
	for _, host := range []string{"lower.azurecr.io.other", "other.east.azurecr.io", "a.azurecr.io", "azure.azurecr.io:443", "abcde-.azurecr.io", strings.Repeat("a", 51) + ".azurecr.io", "abcde-" + strings.Repeat("b", 60) + ".azurecr.io"} {
		bad := c
		bad.Host = host
		if bad.Valid() {
			t.Fatal("unexpected login server", host)
		}
	}
	for _, alter := range []func(*Connection){
		func(x *Connection) { x.CatalogHost = x.Host },
		func(x *Connection) { x.CatalogProject = "other" },
		func(x *Connection) { x.Catalog = false },
		func(x *Connection) { x.CatalogCredential = x.Credential },
	} {
		bad := c
		alter(&bad)
		if bad.Valid() {
			t.Fatal("unexpected authorization")
		}
	}
	write := func(path string, login credential) {
		data, err := json.Marshal(login)
		if err != nil || os.WriteFile(path, data, 0600) != nil {
			t.Fatal("setup")
		}
	}
	write(c.Credential, credential{Host: c.Host, Token: "reader"})
	list := credential{CatalogAPI: "acr", Host: c.Host, Token: "listing"}
	write(c.CatalogCredential, list)
	mode := ""
	calls := 0
	transport := catalogTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Scheme != "https" || req.URL.Host != c.Host || req.Method != "GET" || req.URL.Path != "/acr/v1/_catalog" ||
			req.Header.Get("Authorization") != "Bearer listing" || req.Body != nil || calls > 2 {
			t.Fatal("unexpected authority, credential, path or operation")
		}
		want := "api-version=2021-07-01&n=4"
		if calls == 2 {
			want = "api-version=2021-07-01&last=team%2Fapp%2Fapi&n=4"
		}
		if req.URL.RawQuery != want {
			t.Fatal("invalid cursor", req.URL.RawQuery)
		}
		hdr := make(http.Header)
		code := 200
		payload := `{"repositories":["other/tool","team/app","team/app/api"]}`
		if calls == 1 {
			hdr.Set("Link", `<https://foreign.invalid/swap?last=other>; rel="next"`)
			if mode == "no-link" {
				hdr.Del("Link")
				payload = `{"repositories":["base/one","other/tool","team/app","team/app/api"]}`
			}
		} else {
			switch mode {
			case "revoked":
				code = 401
			case "denied":
				code = 403
			case "redirect":
				code = 302
				hdr.Set("Location", "https://foreign.invalid/")
			case "duplicate":
				payload = `{"repositories":["team/app/api"]}`
			case "regression":
				payload = `{"repositories":["previous/one"]}`
			case "overflow":
				payload = `{"repositories":["team/b","team/c","team/d","team/e","team/f"]}`
			case "path":
				payload = `{"repositories":["team/worker/../nested"]}`
			case "missing":
				payload = `{}`
			case "no-progress":
				payload = `{"repositories":[]}`
				hdr.Set("Link", `</acr/v1/_catalog>; rel="next"`)
			default:
				payload = `{"repositories":["team/application","team/worker"]}`
			}
		}
		return &http.Response{Header: hdr, StatusCode: code, Body: io.NopCloser(strings.NewReader(payload))}, nil
	})
	read := func() ([]string, string) {
		calls = 0
		reader, err := c.connect()
		if err != nil {
			t.Fatal(err)
		}
		reader.client.Transport = transport
		names, state := reader.vendorRepositories(t.Context())
		if reader.auth.Token != "reader" || reader.remaining != 256-calls || reader.policy.Host != c.Host {
			t.Fatal("credential or budget escaped")
		}
		return names, state
	}
	for _, m := range []string{"", "no-link"} {
		mode = m
		if names, state := read(); state != "" || calls != 2 || !slices.Equal(names, []string{"team/app", "team/app/api", "team/worker"}) {
			t.Fatal(mode, names, state)
		}
	}
	for m, want := range map[string]string{
		"revoked": "authentication_failed", "denied": "forbidden", "redirect": incomplete,
		"duplicate": incomplete, "regression": incomplete, "overflow": incomplete, "path": incomplete,
		"missing": incomplete, "no-progress": incomplete,
	} {
		mode = m
		if names, state := read(); state != want || calls != 2 || names != nil {
			t.Fatal(mode, names, state)
		}
	}
	for _, bad := range []credential{
		{CatalogAPI: "acr", Host: c.Host, Username: "test", Password: "fixture"},
		{CatalogAPI: "gar", Host: c.Host, Token: "listing"},
		{CatalogAPI: "acr", Host: "other.azurecr.io", Token: "listing"},
	} {
		write(c.CatalogCredential, bad)
		if names, state := read(); state != "configuration_error" || calls != 0 || names != nil {
			t.Fatal(state)
		}
	}
	write(c.CatalogCredential, list)
	c.Page = 100
	reader, err := c.connect()
	if err != nil {
		t.Fatal(err)
	}
	calls = 0
	reader.client.Transport = catalogTransport(func(req *http.Request) (*http.Response, error) {
		var items []string
		for j := range c.Page {
			items = append(items, fmt.Sprintf("unrelated/repo%03d", calls*c.Page+j))
		}
		calls++
		if calls > 3 {
			t.Fatal("unbounded unrelated enumeration")
		}
		raw, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"repositories":` + string(raw) + `}`))}, nil
	})
	if names, state := reader.vendorRepositories(t.Context()); state != incomplete || names != nil || calls != 3 {
		t.Fatal("listing budget", names, state)
	}
}
