package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// Test a registry, a vendor project API and a pinned token endpoint on the
// same TLS service. No external calls or real credentials.
func TestBoundedProjectDiscovery(t *testing.T) {
	for _, provider := range []string{"harbor", "quay"} {
		t.Run(provider, func(t *testing.T) {
			var mode atomic.Value
			mode.Store("")
			var catalogReads, tokenReads, tagReads atomic.Int32
			hash := func(raw string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw))) }
			config := `{"os":"linux","architecture":"amd64"}`
			manifest := fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q,"size":%d},"layers":[]}`, hash(config), len(config))
			descriptor := fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","size":%d,"digest":%q,"platform":{"architecture":"amd64","os":"linux"}}`, len(manifest), hash(manifest))
			sidecar := fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","size":123,"digest":%q,"platform":{"architecture":"unknown","os":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":%q}}`, hash("sidecar"), hash(manifest))
			index := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + sidecar + "," + descriptor + "]}"
			const opaque = "A+/=&page=7"
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				auth := r.Header.Get("Authorization")
				user, password, _ := r.BasicAuth()
				switch r.URL.Path {
				case "/api/v2.0/projects/team/repositories", "/api/v1/repository":
					catalogReads.Add(1)
					switch mode.Load() {
					case "deny":
						w.WriteHeader(403)
						return
					case "redirect":
						http.Redirect(w, r, "/untrusted", 302)
						return
					}
					if provider == "harbor" {
						if r.URL.Path != "/api/v2.0/projects/team/repositories" || q.Get("page_size") != "1" || user != "robot" || password != "catalog" {
							t.Error("wrong Harbor login or selection")
						}
						w.Header().Set("X-Total-Count", "2")
						switch q.Get("page") {
						case "1":
							fmt.Fprint(w, `[{"name":"team/api"}]`)
						case "2":
							switch mode.Load() {
							case "outside":
								fmt.Fprint(w, `[{"name":"other/project"}]`)
							case "loop":
								fmt.Fprint(w, `[{"name":"team/api"}]`)
							case "drift":
								w.Header().Set("X-Total-Count", "3")
								fmt.Fprint(w, `[{"name":"team/worker"}]`)
							default:
								fmt.Fprint(w, `[{"name":"team/worker"}]`)
							}
						default:
							t.Error("unexpected Harbor page")
						}
					} else {
						if r.URL.Path != "/api/v1/repository" || q.Get("namespace") != "team" || auth != "Bearer catalog" || q.Has("page") {
							t.Error("wrong Quay login or selection")
						}
						switch q.Get("next_page") {
						case "":
							fmt.Fprintf(w, `{"repositories":[{"namespace":"team","name":"api"}],"next_page":%q}`, opaque)
						case opaque:
							switch mode.Load() {
							case "outside":
								fmt.Fprint(w, `{"repositories":[{"namespace":"other","name":"worker"}]}`)
							case "loop":
								fmt.Fprintf(w, `{"repositories":[{"namespace":"team","name":"worker"}],"next_page":%q}`, opaque)
							case "drift":
								fmt.Fprint(w, `{"repositories":[{"namespace":"team","name":"../other"}]}`)
							default:
								fmt.Fprint(w, `{"repositories":[{"namespace":"team","name":"worker"}]}`)
							}
						default:
							t.Error("unexpected Quay cursor")
						}
					}
				case "/auth/token":
					tokenReads.Add(1)
					if user != "reader" || password != "separate" || q.Get("service") != "registry" {
						t.Error("listing login crossed scopes")
					}
					switch q.Get("scope") {
					case "repository:team/api:pull":
						fmt.Fprint(w, `{"token":"api"}`)
					case "repository:team/worker:pull":
						fmt.Fprint(w, `{"token":"worker"}`)
					default:
						t.Error("unexpected scope")
					}
				case "/v2/team/worker/tags/list":
					tagReads.Add(1)
					if auth != "Bearer worker" {
						t.Error("wrong worker token")
					}
					fmt.Fprint(w, `{"name":"team/worker","tags":[]}`)
				case "/v2/team/api/tags/list":
					tagReads.Add(1)
					if auth != "Bearer api" {
						t.Error("wrong API token")
					}
					if q.Get("last") == "" {
						fmt.Fprint(w, `{"name":"team/api","tags":["current"]}`)
					} else {
						fmt.Fprint(w, `{"name":"team/api","tags":[]}`)
					}
				case "/v2/team/api/manifests/current":
					if auth != "Bearer api" {
						t.Error("index login")
					}
					fmt.Fprint(w, index)
				case "/v2/team/api/manifests/" + hash(manifest):
					if auth != "Bearer api" {
						t.Error("manifest login")
					}
					fmt.Fprint(w, manifest)
				case "/v2/team/api/blobs/" + hash(config):
					if auth != "Bearer api" {
						t.Error("config login")
					}
					fmt.Fprint(w, config)
				default:
					t.Error("unexpected route")
					w.WriteHeader(403)
				}
			}))
			defer server.Close()
			host := strings.TrimPrefix(server.URL, "https://")
			dir := t.TempDir()
			service := &TokenService{server.URL + "/auth/token", "registry"}
			c := Connection{Tenant: "local", ID: "lab", Host: host, Catalog: true, Repositories: []string{"team"}, Rate: 50, Page: 1, Interval: 60, CA: dir + "/ca", Credential: dir + "/pull", CatalogAPI: provider, CatalogCredential: dir + "/list", TokenService: service}
			write := func(file string, cred credential) {
				raw, err := json.Marshal(cred)
				if err != nil || os.WriteFile(file, raw, 0600) != nil {
					t.Fatal("credential setup")
				}
			}
			if err := os.WriteFile(c.CA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			write(c.Credential, credential{Host: host, TokenService: service, Username: "reader", Password: "separate"})
			acc := credential{CatalogAPI: provider, Host: host}
			if provider == "quay" {
				acc.Token = "catalog"
			} else {
				acc.Username = "robot"
				acc.Password = "catalog"
			}
			write(c.CatalogCredential, acc)
			out := c.Discover(t.Context())
			if out.State != "connected" || len(out.Repositories) != 2 || len(out.Repositories[0].Images) != 1 || out.Repositories[0].Images[0] != (Image{Tag: "current", Digest: hash(manifest), Index: hash(index), Platform: "linux/amd64"}) || catalogReads.Load() != 2 || tokenReads.Load() != 2 || tagReads.Load() != 3 {
				t.Fatal("unexpected project result", out.State)
			}
			raw, err := json.Marshal(out)
			if err != nil || bytes.Contains(raw, []byte("catalog")) || bytes.Contains(raw, []byte("separate")) {
				t.Fatal("unexpected private output")
			}
			for trigger, want := range map[string]string{"deny": "forbidden", "redirect": incomplete, "loop": incomplete, "outside": incomplete, "drift": incomplete} {
				mode.Store(trigger)
				if result := c.Discover(t.Context()); result.State != want || len(result.Repositories) > 0 || tokenReads.Load() != 2 || tagReads.Load() != 3 {
					t.Fatal("invalid project used for token scope", trigger, result.State)
				}
			}
			acc.CatalogAPI = ""
			write(c.CatalogCredential, acc)
			n := catalogReads.Load()
			if c.Discover(t.Context()).State != "configuration_error" || n != catalogReads.Load() {
				t.Fatal("missing purpose pin")
			}
			for _, mutate := range []func(*Connection){
				func(v *Connection) { v.Catalog = false }, func(v *Connection) { v.CatalogAPI = "other" }, func(v *Connection) { v.CatalogCredential = v.Credential },
				func(v *Connection) { v.CatalogCredential = "" }, func(v *Connection) { v.Repositories = []string{"team/path"} },
			} {
				bad := c
				mutate(&bad)
				if bad.Valid() {
					t.Fatal("invalid catalog accepted")
				}
			}
		})
	}
}

func TestIndexSubjects(t *testing.T) {
	digest := func(b string) string { return "sha256:" + strings.Repeat(b, 64) }
	app := descriptor{Digest: digest("a"), Size: 10, Platform: &platformInfo{OS: "linux", Arch: "amd64"}}
	sidecar := descriptor{Digest: digest("b"), Media: oci + "manifest.v1+json", Size: 10, Platform: &platformInfo{OS: "unknown", Arch: "unknown"}, Annotations: map[string]string{"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": app.Digest}}
	if result, ok := platformDescriptors([]descriptor{sidecar, app}); !ok || len(result) != 1 || result[0].Digest != app.Digest {
		t.Fatal("lost platform")
	}
	for _, entries := range [][]descriptor{{sidecar}, {app, app}, {app, sidecar, sidecar}} {
		if _, ok := platformDescriptors(entries); ok {
			t.Fatal("ambiguous or orphan sidecar")
		}
	}
	for _, mutate := range []func(*descriptor){
		func(d *descriptor) { d.Annotations = nil }, func(d *descriptor) { d.Platform = app.Platform },
		func(d *descriptor) {
			d.Annotations = map[string]string{"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": digest("c")}
		},
		func(d *descriptor) { d.Media = "wrong" },
	} {
		bad := sidecar
		mutate(&bad)
		if _, ok := platformDescriptors([]descriptor{bad, app}); ok {
			t.Fatal("invalid sidecar treated as verified")
		}
	}
}
