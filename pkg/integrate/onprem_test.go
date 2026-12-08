package integrate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tlsServer starts a TLS test server and writes its CA to a file.
func tlsServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv, ca
}

func versionOK(w http.ResponseWriter) { fmt.Fprint(w, `{"gitVersion":"v1.32.4"}`) }

func TestRancherProxy(t *testing.T) {
	const token = "token-abcde:s3cret"
	var paths []string
	srv, ca := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/v3/clusters":
			fmt.Fprint(w, `{"data":[{"id":"local","name":"local","state":"active"},{"id":"c-m-7xk2p9qz","name":"prod","state":"updating"}]}`)
		case "/k8s/clusters/c-m-7xk2p9qz/version":
			versionOK(w)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	t.Setenv("RT", token)
	in := Integration{Name: "r", Kind: KindRancher, Endpoint: srv.URL, Settings: map[string]string{"cluster": "prod", "ca_file": ca}, Secrets: map[string]string{"token": "env:RT"}}
	conn, err := Connect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(conn.Client.Server(), "/k8s/clusters/c-m-7xk2p9qz") {
		t.Fatalf("server %s", conn.Client.Server())
	}
	if len(conn.Notes) != 1 || !strings.Contains(conn.Notes[0], "updating") {
		t.Fatalf("notes %v", conn.Notes)
	}
	if _, err := conn.Client.ServerVersion(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(conn.Client.Identity(), "s3cret") {
		t.Fatal("identity leaks the token secret")
	}

	// A cluster ID skips /v3 entirely: a cluster-scoped key cannot call it.
	paths = nil
	in.Settings["cluster"] = "c-m-7xk2p9qz"
	if _, err := Connect(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/v3") {
			t.Fatalf("called %s with a cluster ID", p)
		}
	}

	in.Settings["cluster"] = "staging"
	if _, err := Connect(context.Background(), in); err == nil || !strings.Contains(err.Error(), "prod (c-m-7xk2p9qz)") {
		t.Fatalf("unknown cluster: %v", err)
	}
	t.Setenv("RT", "token-abcde:wrong")
	if _, err := Connect(context.Background(), Integration{Name: "r", Kind: KindRancher, Endpoint: srv.URL, Settings: map[string]string{"cluster": "prod", "ca_file": ca}, Secrets: map[string]string{"token": "env:RT"}}); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("bad token: %v", err)
	}
}

func TestNKEKubeconfig(t *testing.T) {
	kube, kubeCA := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer nke-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		versionOK(w)
	})
	caPEM, _ := os.ReadFile(kubeCA)
	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: c
clusters: [{name: k, cluster: {server: %q, certificate-authority-data: %s}}]
users: [{name: u, user: {token: nke-token}}]
contexts: [{name: c, context: {cluster: k, user: u}}]
`, kube.URL, base64.StdEncoding.EncodeToString(caPEM))
	pc, pcCA := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "krino" || p != "pc-pass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/karbon/v1/k8s/clusters/prod/kubeconfig" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"kube_config": kc})
	})
	t.Setenv("PCP", "pc-pass")
	in := Integration{Name: "n", Kind: KindNutanix, Endpoint: pc.URL, Settings: map[string]string{"mode": "nke", "username": "krino", "cluster": "prod", "ca_file": pcCA}, Secrets: map[string]string{"password": "env:PCP"}}
	conn, err := Connect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if conn.Client.Server() != kube.URL {
		t.Fatalf("server %s", conn.Client.Server())
	}
	if _, err := conn.Client.ServerVersion(context.Background()); err != nil {
		t.Fatal(err)
	}
	in.Settings["cluster"] = "nope"
	if _, err := Connect(context.Background(), in); err == nil || !strings.Contains(err.Error(), "no NKE cluster") {
		t.Fatalf("missing cluster: %v", err)
	}
	t.Setenv("PCP", "bad")
	in.Settings["cluster"] = "prod"
	if _, err := Connect(context.Background(), in); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("bad password: %v", err)
	}
}

func TestVSphereLogin(t *testing.T) {
	// A JWT-shaped session token with an exp claim.
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1893456000}`))
	session := "eyJhbGciOiJSUzI1NiJ9." + claims + ".sig"
	guest, guestCA := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+session {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		versionOK(w)
	})
	guestPEM, _ := os.ReadFile(guestCA)
	var bodies []map[string]string
	sup, supCA := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" { // the Supervisor's own API
			versionOK(w)
			return
		}
		u, p, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Path != "/wcp/login" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !ok || u != "krino@vsphere.local" || p != "sso-pass" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		b := map[string]string{}
		_ = json.Unmarshal(raw, &b)
		bodies = append(bodies, b)
		out := map[string]string{"session_id": session}
		if b["guest_cluster_name"] != "" {
			out["guest_cluster_server"] = strings.TrimPrefix(guest.URL, "https://")
			out["guest_cluster_ca"] = base64.StdEncoding.EncodeToString(guestPEM)
		}
		json.NewEncoder(w).Encode(out)
	})
	old := supervisorAPI
	supervisorAPI = func(string) string { return sup.URL }
	t.Cleanup(func() { supervisorAPI = old })
	t.Setenv("VSP", "sso-pass")
	in := Integration{Name: "v", Kind: KindVSphere, Endpoint: sup.URL,
		Settings: map[string]string{"username": "krino@vsphere.local", "namespace": "team-a", "guest_cluster": "prod", "ca_file": supCA},
		Secrets:  map[string]string{"password": "env:VSP"}}
	conn, err := Connect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if bodies[0]["guest_cluster_name"] != "prod" || bodies[0]["guest_cluster_namespace"] != "team-a" {
		t.Fatalf("login body %v", bodies[0])
	}
	if conn.Client.Server() != guest.URL {
		t.Fatalf("server %s, want %s", conn.Client.Server(), guest.URL)
	}
	if _, err := conn.Client.ServerVersion(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(conn.Notes) == 0 || !strings.Contains(conn.Notes[0], "2030-01-01") {
		t.Fatalf("notes %v", conn.Notes)
	}

	// Supervisor only: no body, the Supervisor's own API.
	delete(in.Settings, "guest_cluster")
	conn, err = Connect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(bodies[1]) != 0 || conn.Client.Server() != sup.URL {
		t.Fatalf("supervisor login body %v server %s", bodies[1], conn.Client.Server())
	}
	t.Setenv("VSP", "wrong")
	if _, err := Connect(context.Background(), in); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("bad password: %v", err)
	}
}

func TestPlatformGrants(t *testing.T) {
	r := Grant(Integration{Name: "r", Kind: KindRancher, Endpoint: "https://rancher.example", Settings: map[string]string{"cluster": "c-m-7xk2p9qz"}}, GrantOptions{Principal: "u-abcde"})
	for _, want := range []string{"kind: RoleTemplate", "context: cluster", "userName: u-abcde", "namespace: c-m-7xk2p9qz", "User Base", "verbs: [get, list, watch]"} {
		if !strings.Contains(r, want) {
			t.Errorf("rancher grant lacks %q", want)
		}
	}
	if strings.Contains(r, "secrets") || strings.Contains(r, "create") && strings.Contains(r, "verbs: [create") {
		t.Error("rancher grant gives write or secret access")
	}
	v := Grant(Integration{Name: "v", Kind: KindVSphere, Settings: map[string]string{"username": "krino@vsphere.local", "namespace": "team-a", "guest_cluster": "prod"}}, GrantOptions{})
	if !strings.Contains(v, `name: "sso:krino@vsphere.local"`) || !strings.Contains(v, "Can view") {
		t.Errorf("vsphere grant:\n%s", v)
	}
	for host, want := range map[string]string{"quay.io": "ORG+", "ghcr.io": "read:packages", "registry.redhat.io": "terms-based-registry", "harbor.corp.example": "Pull Repository"} {
		g := Grant(Integration{Name: "x", Kind: KindRegistry, Endpoint: host}, GrantOptions{})
		if !strings.Contains(g, want) {
			t.Errorf("%s grant lacks %q", host, want)
		}
	}
}
