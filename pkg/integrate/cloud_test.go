package integrate

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"context"
)

// fakeKube is an API server that accepts one bearer token.
func fakeKube(t *testing.T, accept func(token string) bool) (*httptest.Server, string) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !accept(tok) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"gitVersion":"v1.33.2-eks"}`)
	}))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return srv, base64.StdEncoding.EncodeToString(ca)
}

func secretEnv(t *testing.T, kv map[string]string) map[string]string {
	refs := map[string]string{}
	for k, v := range kv {
		name := "KRINO_T_" + strings.ToUpper(k)
		t.Setenv(name, v)
		refs[k] = "env:" + name
	}
	return refs
}

func pinNow(t *testing.T, at time.Time) {
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

func TestEKSDescribesTheClusterAndPresentsAValidTokenShape(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	pinNow(t, at)
	var gotToken string
	kubeSrv, ca := fakeKube(t, func(tok string) bool { gotToken = tok; return strings.HasPrefix(tok, "k8s-aws-v1.") })
	eks := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if r.URL.Path != "/clusters/prod" || !strings.Contains(auth, "Credential=AKIAEXAMPLE/20261208/eu-west-1/eks/aws4_request") {
			t.Errorf("DescribeCluster path %s auth %s", r.URL.Path, auth)
		}
		json.NewEncoder(w).Encode(map[string]any{"cluster": map[string]any{
			"endpoint": kubeSrv.URL, "status": "ACTIVE", "certificateAuthority": map[string]string{"data": ca},
			"accessConfig":       map[string]any{"authenticationMode": "API_AND_CONFIG_MAP"},
			"resourcesVpcConfig": map[string]any{"endpointPublicAccess": true, "publicAccessCidrs": []string{"0.0.0.0/0"}},
		}})
	}))
	defer eks.Close()
	oldEP, oldHTTP := awsEndpoint, cloudHTTP
	awsEndpoint = func(service, region string) string {
		if service == "eks" {
			return eks.URL
		}
		return "https://sts." + region + ".amazonaws.com"
	}
	cloudHTTP = eks.Client()
	defer func() { awsEndpoint, cloudHTTP = oldEP, oldHTTP }()

	in := Integration{Name: "prod", Kind: KindEKS, Settings: map[string]string{"region": "eu-west-1", "cluster": "prod"},
		Secrets: secretEnv(t, map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "secret"})}
	c, notes, err := eksClient(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "0.0.0.0/0") {
		t.Errorf("notes = %v", notes)
	}
	if _, err := c.ServerVersion(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The token is what aws-iam-authenticator verifies: base64url without
	// padding of a presigned STS URL with only the allowed parameters, and
	// the cluster name in a signed header.
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(gotToken, "k8s-aws-v1."))
	if err != nil {
		t.Fatalf("token is not unpadded base64url: %v", err)
	}
	u, _ := url.Parse(string(raw))
	q := u.Query()
	if u.Host != "sts.eu-west-1.amazonaws.com" || q.Get("Action") != "GetCallerIdentity" || q.Get("X-Amz-Expires") != "60" ||
		q.Get("X-Amz-SignedHeaders") != "host;x-k8s-aws-id" || q.Get("X-Amz-Signature") == "" {
		t.Errorf("presigned URL = %s", raw)
	}
	allowed := map[string]bool{"action": true, "version": true, "x-amz-algorithm": true, "x-amz-credential": true, "x-amz-date": true,
		"x-amz-expires": true, "x-amz-security-token": true, "x-amz-signature": true, "x-amz-signedheaders": true}
	for k := range q {
		if !allowed[strings.ToLower(k)] {
			t.Errorf("query parameter %q would be rejected by the authenticator", k)
		}
	}
}

func TestAKSUsesEntraAndRefusesAdminEquivalentLocalAccounts(t *testing.T) {
	kubeSrv, ca := fakeKube(t, func(tok string) bool { return tok == "tok:"+aksServerApp+"/.default" })
	kubeconfig := func(user string) string {
		return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: c
clusters: [{name: c, cluster: {server: %q, certificate-authority-data: %q}}]
contexts: [{name: c, context: {cluster: c, user: u}}]
users: [{name: u, user: %s}]
`, kubeSrv.URL, ca, user)))
	}
	entra := true
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			r.ParseForm()
			if r.URL.Path != "/tenant-1/oauth2/v2.0/token" || r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_id") != "app-1" || r.Form.Get("client_secret") != "s3cret" {
				t.Errorf("token request %s %v", r.URL.Path, r.Form)
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok:" + r.Form.Get("scope"), "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, "/listClusterUserCredential"):
			if r.Method != http.MethodPost || r.URL.Query().Get("format") != "exec" || r.URL.Query().Get("api-version") != aksAPIVersion ||
				r.Header.Get("Authorization") != "Bearer tok:https://management.azure.com/.default" {
				t.Errorf("credential request %s %s", r.Method, r.URL)
			}
			user := `{exec: {apiVersion: client.authentication.k8s.io/v1beta1, command: kubelogin, args: [get-token, --server-id, ` + aksServerApp + `]}}`
			if !entra {
				user = `{client-certificate-data: "", token: "static-admin-ish"}`
			}
			json.NewEncoder(w).Encode(map[string]any{"kubeconfigs": []map[string]string{{"name": "clusterUser", "value": kubeconfig(user)}}})
		case strings.HasSuffix(r.URL.Path, "/managedClusters/aks1"):
			props := map[string]any{"disableLocalAccounts": false}
			if entra {
				props["aadProfile"] = map[string]any{"managed": true, "tenantID": "tenant-1"}
			}
			json.NewEncoder(w).Encode(map[string]any{"properties": props})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	oldLogin, oldARM, oldHTTP := entraLogin, armBase, cloudHTTP
	entraLogin, armBase, cloudHTTP = srv.URL, srv.URL, srv.Client()
	defer func() { entraLogin, armBase, cloudHTTP = oldLogin, oldARM, oldHTTP }()

	in := Integration{Name: "aks", Kind: KindAKS, Settings: map[string]string{"tenant_id": "tenant-1", "client_id": "app-1",
		"subscription_id": "sub", "resource_group": "rg", "cluster": "aks1"}, Secrets: secretEnv(t, map[string]string{"client_secret": "s3cret"})}
	c, notes, err := aksClient(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ServerVersion(context.Background()); err != nil {
		t.Fatalf("the API server did not get an Entra token for the AKS server app: %v", err)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "local accounts are enabled") {
		t.Errorf("notes = %v", notes)
	}

	entra = false
	if _, _, err := aksClient(context.Background(), in); err == nil || !strings.Contains(err.Error(), "admin-equivalent") {
		t.Errorf("a cluster without Entra must be refused: %v", err)
	}
}

func TestACRExchangesAnEntraTokenForARefreshToken(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.URL.Path {
		case "/tenant-1/oauth2/v2.0/token":
			if r.Form.Get("scope") != "https://containerregistry.azure.net/.default" {
				t.Errorf("scope %q", r.Form.Get("scope"))
			}
			json.NewEncoder(w).Encode(map[string]any{"access_token": "entra", "expires_in": 3600})
		case "/oauth2/exchange":
			if r.Form.Get("grant_type") != "access_token" || r.Form.Get("service") != "myregistry.azurecr.io" || r.Form.Get("access_token") != "entra" || r.Form.Get("tenant") != "tenant-1" {
				t.Errorf("exchange form %v", r.Form)
			}
			fmt.Fprint(w, `{"refresh_token":"acr-rt"}`)
		}
	}))
	defer srv.Close()
	oldLogin, oldHTTP, oldACR := entraLogin, cloudHTTP, acrBase
	entraLogin, cloudHTTP, acrBase = srv.URL, srv.Client(), func(string) string { return srv.URL }
	defer func() { entraLogin, cloudHTTP, acrBase = oldLogin, oldHTTP, oldACR }()
	in := Integration{Kind: KindAKS, Settings: map[string]string{"tenant_id": "tenant-1", "client_id": "app-1"},
		Secrets: secretEnv(t, map[string]string{"client_secret": "x"})}
	u, p, err := acrAuth(context.Background(), in, "myregistry.azurecr.io")
	if err != nil || u != "00000000-0000-0000-0000-000000000000" || p != "acr-rt" {
		t.Errorf("u=%q p=%q err=%v", u, p, err)
	}
	if _, _, err := acrAuth(context.Background(), in, "evil.example.com"); err == nil {
		t.Error("a non-ACR host got an ACR token")
	}
}

func TestECRTokenAndHostPattern(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Target") != "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken" ||
			r.Header.Get("Content-Type") != "application/x-amz-json-1.1" ||
			!strings.Contains(r.Header.Get("Authorization"), "/us-gov-west-1/ecr/aws4_request") ||
			!strings.Contains(r.Header.Get("Authorization"), "x-amz-target") {
			t.Errorf("headers %v", r.Header)
		}
		fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q,"proxyEndpoint":"https://x"}]}`, base64.StdEncoding.EncodeToString([]byte("AWS:pw")))
	}))
	defer srv.Close()
	oldEP, oldHTTP := awsEndpoint, cloudHTTP
	awsEndpoint, cloudHTTP = func(string, string) string { return srv.URL }, srv.Client()
	defer func() { awsEndpoint, cloudHTTP = oldEP, oldHTTP }()
	in := Integration{Kind: KindEKS, Settings: map[string]string{"region": "us-gov-west-1"},
		Secrets: secretEnv(t, map[string]string{"access_key_id": "AKIA", "secret_access_key": "s"})}
	u, p, err := ecrAuth(context.Background(), in, "123456789012.dkr.ecr.us-gov-west-1.amazonaws.com")
	if err != nil || u != "AWS" || p != "pw" {
		t.Errorf("u=%q p=%q err=%v", u, p, err)
	}
	for host, want := range map[string]bool{
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com":      true,
		"123456789012.dkr-ecr.eu-west-1.on.aws":             true,
		"123456789012.dkr.ecr-fips.us-east-1.amazonaws.com": true,
		"public.ecr.aws": false,
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com.evil": false,
	} {
		if ecrHost.MatchString(host) != want {
			t.Errorf("ecrHost(%s) = %v", host, !want)
		}
	}
}

func TestGKESignsAJWTTheKeyVerifies(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyJSON, _ := json.Marshal(gcpKey{ClientEmail: "krino@proj.iam.gserviceaccount.com", PrivateKeyID: "kid1",
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.json")
	os.WriteFile(keyPath, keyJSON, 0o600)

	kubeSrv, ca := fakeKube(t, func(tok string) bool { return tok == "goog-token" })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			r.ParseForm()
			parts := strings.Split(r.Form.Get("assertion"), ".")
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
				t.Errorf("JWT signature does not verify: %v", err)
			}
			claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
			if !strings.Contains(string(claims), `"scope":"https://www.googleapis.com/auth/cloud-platform"`) || r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				t.Errorf("claims %s grant %s", claims, r.Form.Get("grant_type"))
			}
			fmt.Fprint(w, `{"access_token":"goog-token","expires_in":3600}`)
		case r.URL.Path == "/v1/projects/p1/locations/europe-west1/clusters/c1":
			json.NewEncoder(w).Encode(map[string]any{"endpoint": strings.TrimPrefix(kubeSrv.URL, "https://"),
				"masterAuth": map[string]string{"clusterCaCertificate": ca}})
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	oldTok, oldGKE, oldHTTP := googleTokenURL, gkeBase, cloudHTTP
	googleTokenURL, gkeBase, cloudHTTP = srv.URL+"/token", srv.URL, srv.Client()
	defer func() { googleTokenURL, gkeBase, cloudHTTP = oldTok, oldGKE, oldHTTP }()

	in := Integration{Kind: KindGKE, Settings: map[string]string{"project": "p1", "location": "europe-west1", "cluster": "c1"},
		Secrets: map[string]string{"service_account_key": "file:" + keyPath}}
	c, _, err := gkeClient(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ServerVersion(context.Background()); err != nil {
		t.Fatal(err)
	}
}
