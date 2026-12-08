//go:build apiserver

// These tests run against a real kube-apiserver and etcd with RBAC enforced,
// so the permission checks are judged by the same authorizer a production
// cluster uses rather than by a mock that agrees with Krino by construction.
//
//	setup-envtest use 1.34.1 --bin-dir /tmp/envtest
//	KRINO_APISERVER_ASSETS=$(setup-envtest use 1.34.1 --bin-dir /tmp/envtest -p path) \
//	  go test -tags apiserver ./pkg/integrate/
package integrate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/kubeclient"
)

type apiserver struct {
	url     string
	ca      []byte
	kubectl string
	dir     string
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// tokens: admin is in system:masters; the others start with nothing.
var tokens = map[string]string{"admin": "admin-token", "reader": "reader-token", "nobody": "nobody-token", "greedy": "greedy-token"}

func startAPIServer(t *testing.T) *apiserver {
	assets := os.Getenv("KRINO_APISERVER_ASSETS")
	if assets == "" {
		t.Skip("set KRINO_APISERVER_ASSETS to a directory holding etcd and kube-apiserver")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ep, pp := freePort(t), freePort(t)
	etcd := exec.CommandContext(ctx, filepath.Join(assets, "etcd"),
		"--data-dir", filepath.Join(dir, "etcd"),
		"--listen-client-urls", fmt.Sprintf("http://127.0.0.1:%d", ep),
		"--advertise-client-urls", fmt.Sprintf("http://127.0.0.1:%d", ep),
		"--listen-peer-urls", fmt.Sprintf("http://127.0.0.1:%d", pp),
		"--initial-advertise-peer-urls", fmt.Sprintf("http://127.0.0.1:%d", pp),
		"--initial-cluster", fmt.Sprintf("default=http://127.0.0.1:%d", pp))
	etcd.Stdout, etcd.Stderr = nil, nil
	if err := etcd.Start(); err != nil {
		t.Fatal(err)
	}

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	os.WriteFile(filepath.Join(dir, "sa.key"), keyPEM, 0o600)
	var csv strings.Builder
	for user, tok := range tokens {
		groups := ""
		if user == "admin" {
			groups = `,"system:masters"`
		}
		fmt.Fprintf(&csv, "%s,%s,%s%s\n", tok, user, user, groups)
	}
	os.WriteFile(filepath.Join(dir, "tokens.csv"), []byte(csv.String()), 0o600)

	port := freePort(t)
	certDir := filepath.Join(dir, "certs")
	api := exec.CommandContext(ctx, filepath.Join(assets, "kube-apiserver"),
		"--etcd-servers", fmt.Sprintf("http://127.0.0.1:%d", ep),
		"--bind-address", "127.0.0.1", "--secure-port", fmt.Sprint(port),
		"--cert-dir", certDir,
		"--token-auth-file", filepath.Join(dir, "tokens.csv"),
		"--authorization-mode", "RBAC",
		"--service-account-issuer", "https://kubernetes.default.svc",
		"--service-account-key-file", filepath.Join(dir, "sa.key"),
		"--service-account-signing-key-file", filepath.Join(dir, "sa.key"),
		"--service-cluster-ip-range", "10.0.0.0/24",
		"--disable-admission-plugins", "ServiceAccount")
	logf, _ := os.Create(filepath.Join(dir, "apiserver.log"))
	api.Stdout, api.Stderr = logf, logf
	if err := api.Start(); err != nil {
		t.Fatal(err)
	}

	s := &apiserver{url: fmt.Sprintf("https://127.0.0.1:%d", port), kubectl: filepath.Join(assets, "kubectl"), dir: dir}
	deadline := time.Now().Add(60 * time.Second)
	var lastErr error
	for {
		ca, err := os.ReadFile(filepath.Join(certDir, "apiserver.crt"))
		if err == nil {
			s.ca = ca
			c, _ := kubeclient.New(kubeclient.Config{Server: s.url, CAData: ca, Token: tokens["admin"], ServerName: "kubernetes"})
			// Ready once RBAC's bootstrap roles exist.
			var cr map[string]any
			lastErr = c.Get(context.Background(), "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/system:public-info-viewer", &cr)
			if lastErr == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(filepath.Join(dir, "apiserver.log"))
			t.Fatalf("kube-apiserver did not become ready (last error: %v):\n%s", lastErr, tail(string(log), 800))
		}
		time.Sleep(300 * time.Millisecond)
	}
	return s
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func (s *apiserver) client(t *testing.T, user string) *kubeclient.Client {
	c, err := kubeclient.New(kubeclient.Config{Server: s.url, CAData: s.ca, Token: tokens[user], ServerName: "kubernetes", Describe: "token for " + user})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// apply runs kubectl as the admin, the way a cluster administrator applies
// the grant Krino prints. Krino itself never applies it.
func (s *apiserver) apply(t *testing.T, manifest string) {
	t.Helper()
	cmd := exec.Command(s.kubectl, "--server", s.url, "--token", tokens["admin"],
		"--certificate-authority", filepath.Join(s.dir, "certs", "apiserver.crt"), "--tls-server-name", "kubernetes", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply: %v\n%s", err, out)
	}
}

func TestPermissionChecksAgainstARealAPIServer(t *testing.T) {
	s := startAPIServer(t)
	ctx := context.Background()

	// Before any grant, the reader can do nothing and must not be "ready".
	r, err := CheckCluster(ctx, s.client(t, "reader"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Ready() || len(r.Missing(Required)) == 0 {
		t.Fatalf("reader with no grant reported ready: %v", r.Summary())
	}

	// The administrator applies exactly what krino integrate grant prints,
	// bound to the reader user.
	s.apply(t, ReaderClusterRole(true)+subjectBinding("User", "reader"))
	r, err = CheckCluster(ctx, s.client(t, "reader"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Ready() {
		t.Errorf("reader with the grant is not ready: %v", r.Summary())
	}
	if len(r.Missing(Optional)) != 0 {
		t.Errorf("optional missing with RBAC read granted: %v", needList(r.Missing(Optional)))
	}
	if x := r.Excessive(); len(x) != 0 {
		t.Errorf("the grant Krino prints gives it excess permissions: %v", needList(x))
	}
	if r.Username != "reader" {
		t.Errorf("whoami = %q", r.Username)
	}
	// OpenShift-only checks are skipped on a cluster that does not serve them.
	for _, c := range r.Checks {
		if c.Group == "route.openshift.io" && c.Skipped == "" {
			t.Errorf("routes check was asked on a cluster without OpenShift: %+v", c)
		}
	}

	// It can really list what a scan lists, and really cannot read Secrets.
	rc := s.client(t, "reader")
	if _, err := rc.List(ctx, "/api/v1/pods"); err != nil {
		t.Errorf("reader cannot list pods: %v", err)
	}
	if _, err := rc.List(ctx, "/api/v1/secrets"); !kubeclient.IsForbidden(err) {
		t.Errorf("reader listing secrets: err = %v, want forbidden", err)
	}

	// An identity with nothing is not ready, and says what is missing.
	n, _ := CheckCluster(ctx, s.client(t, "nobody"))
	if n.Ready() || !strings.Contains(strings.Join(n.Summary(), " "), "NOT READY") {
		t.Errorf("nobody: %v", n.Summary())
	}

	// An over-privileged identity is ready, and is told it is over-privileged.
	s.apply(t, `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: greedy-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: greedy}]
`)
	g, _ := CheckCluster(ctx, s.client(t, "greedy"))
	if !g.Ready() || len(g.Excessive()) < 5 || !strings.Contains(strings.Join(g.Summary(), " "), "OVER-PRIVILEGED") {
		t.Errorf("greedy: %v", g.Summary())
	}

	// A wrong token is told apart from a missing permission.
	bad, _ := kubeclient.New(kubeclient.Config{Server: s.url, CAData: s.ca, Token: "wrong", ServerName: "kubernetes"})
	if _, err := CheckCluster(ctx, bad); err == nil || !strings.Contains(err.Error(), "rejected the credential") {
		t.Errorf("bad token: err = %v", err)
	}
	// Collect, as the reader, what a scan reads: a pod (whose kubelet
	// reported the digest it runs), its Service and an Ingress in front.
	s.apply(t, `apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: v1
kind: Pod
metadata: {name: web-1, namespace: shop, labels: {app: web}}
spec:
  containers: [{name: web, image: "registry.example/shop/web:1.4"}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: shop}
spec: {selector: {app: web}, ports: [{port: 80}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: shop}
spec:
  rules: [{host: shop.example, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}}]
`)
	digest := "sha256:" + strings.Repeat("ab", 32)
	cmd := exec.Command(s.kubectl, "--server", s.url, "--token", tokens["admin"],
		"--certificate-authority", filepath.Join(s.dir, "certs", "apiserver.crt"), "--tls-server-name", "kubernetes",
		"-n", "shop", "patch", "pod", "web-1", "--subresource=status", "--type=merge", "-p",
		`{"status":{"containerStatuses":[{"name":"web","image":"registry.example/shop/web:1.4","imageID":"registry.example/shop/web@`+digest+`","ready":true,"restartCount":0,"state":{"running":{}}}]}}`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("patch status: %v\n%s", err, out)
	}
	inv, err := Collect(ctx, rc)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Images) != 1 || inv.Images[0].PullRef() != "registry.example/shop/web@"+digest || inv.Images[0].Pods[0] != "shop/web-1" {
		t.Fatalf("images = %+v", inv.Images)
	}
	if len(inv.Gaps) != 0 {
		t.Errorf("gaps with every permission granted: %v", inv.Gaps)
	}
	if len(inv.Objects.Ingresses) != 1 || len(inv.Objects.Services) < 1 || !inv.Objects.RBACProvided {
		t.Errorf("objects: %d ingresses, %d services, rbac %v", len(inv.Objects.Ingresses), len(inv.Objects.Services), inv.Objects.RBACProvided)
	}

	// Without the RBAC part of the grant, collection still works and says
	// what is missing.
	s.apply(t, ReaderClusterRole(false))
	inv2, err := Collect(ctx, rc)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv2.Gaps) == 0 || !strings.Contains(strings.Join(inv2.Gaps, " "), "not permitted to list roles") {
		t.Errorf("gaps without RBAC read = %v", inv2.Gaps)
	}

	t.Logf("reader: %s", strings.Join(r.Summary(), " | "))
	t.Logf("greedy: %s", strings.Join(g.Summary(), " | "))
}
