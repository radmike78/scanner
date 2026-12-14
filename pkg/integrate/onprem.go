package integrate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

// nutanixClient connects to a Nutanix Kubernetes cluster.
//
// NKP (Nutanix Kubernetes Platform, formerly D2iQ DKP) is Cluster API based
// and, once reached, plain Kubernetes: a ServiceAccount token or a
// kubeconfig, exactly like any distribution.
//
// NKE (formerly Karbon) clusters are reached through Prism Central, which
// issues a kubeconfig for a Prism Central user from
// GET /karbon/v1/k8s/clusters/{name}/kubeconfig. That kubeconfig's token
// lasts about a day, so Krino asks for a fresh one on every connection
// rather than storing it. The kubeconfig grants nothing by itself: the
// Prism Central user still needs a Kubernetes binding (see the grant).
func nutanixClient(ctx context.Context, in Integration) (*kubeclient.Client, Notes, error) {
	mode := in.Setting("mode")
	if mode == "" || mode == "nkp" {
		c, err := tokenOrKubeconfig(in)
		return c, nil, err
	}
	if mode != "nke" {
		return nil, nil, fmt.Errorf("mode must be nkp or nke, not %q", mode)
	}
	user, cluster := in.Setting("username"), in.Setting("cluster")
	if user == "" || cluster == "" || in.Endpoint == "" {
		return nil, nil, errors.New("NKE needs the Prism Central endpoint, username and cluster settings")
	}
	pass, err := in.Secret("password")
	if err != nil {
		return nil, nil, err
	}
	hc, err := tlsClient(in.Setting("ca_file"))
	if err != nil {
		return nil, nil, err
	}
	base := strings.TrimSuffix(in.Endpoint, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/karbon/v1/k8s/clusters/"+url.PathEscape(cluster)+"/kubeconfig", nil)
	if err != nil {
		return nil, nil, err
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, nil, errors.New("Prism Central rejected the username or password")
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil, fmt.Errorf("Prism Central has no NKE cluster %q (or this user cannot see it)", cluster)
	case resp.StatusCode/100 != 2:
		return nil, nil, httpErr("NKE kubeconfig", resp, raw)
	}
	var out struct {
		KubeConfig string `json:"kube_config"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.KubeConfig == "" {
		return nil, nil, errors.New("Prism Central returned no kubeconfig")
	}
	// The kubeconfig is used in memory and never written to disk.
	cfg, err := kubeclient.ParseKubeconfig([]byte(out.KubeConfig), "", kubeclient.LoadOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("NKE kubeconfig: %w", err)
	}
	cfg.Describe = "NKE kubeconfig for Prism Central user " + user
	c, err := kubeclient.New(cfg)
	return c, Notes{"NKE is superseded by NKP; check the Nutanix end-of-life list for this cluster's version"}, err
}

// vsphereClient connects to vSphere Kubernetes Service (VKS, formerly TKG
// on vSphere with Tanzu). It does what the kubectl-vsphere plugin does,
// without running it: POST /wcp/login on the Supervisor with the SSO user
// and password, which returns a session token (a JWT, about 10 hours) and,
// for a workload cluster, its address and CA.
//
// Broadcom does not document this endpoint; its shape comes from the
// plugin's observed behaviour and community tooling. If it changes, the
// fallback is an in-cluster ServiceAccount token (kind kubernetes).
func vsphereClient(ctx context.Context, in Integration) (*kubeclient.Client, Notes, error) {
	user := in.Setting("username")
	pass, err := in.Secret("password")
	if err != nil {
		return nil, nil, err
	}
	caFile := in.Setting("ca_file")
	hc, err := tlsClient(caFile)
	if err != nil {
		return nil, nil, err
	}
	sup, err := url.Parse(strings.TrimSuffix(in.Endpoint, "/"))
	if err != nil || sup.Scheme != "https" {
		return nil, nil, fmt.Errorf("endpoint must be the Supervisor's https address, not %q", in.Endpoint)
	}
	var body []byte
	guest, ns := in.Setting("guest_cluster"), in.Setting("namespace")
	if guest != "" {
		if ns == "" {
			return nil, nil, errors.New("guest_cluster needs the namespace setting (its vSphere Namespace)")
		}
		body, _ = json.Marshal(map[string]string{"guest_cluster_name": guest, "guest_cluster_namespace": ns})
	}
	loginURL := *sup
	loginURL.Host = sup.Hostname() + ":443"
	if p := sup.Port(); p != "" && p != "6443" {
		loginURL.Host = sup.Host
	}
	loginURL.Path = "/wcp/login"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL.String(), strings.NewReader(string(body)))
	if err != nil {
		return nil, nil, err
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, nil, errors.New("the Supervisor rejected the SSO username or password")
	case resp.StatusCode == http.StatusNotFound:
		return nil, nil, errors.New("no /wcp/login on this address: the endpoint must be the Supervisor's control plane address, not vCenter")
	case resp.StatusCode == http.StatusForbidden:
		return nil, nil, fmt.Errorf("the SSO user has no access to vSphere Namespace %q (needs at least Can view)", ns)
	case resp.StatusCode/100 != 2:
		return nil, nil, httpErr("vSphere login", resp, raw)
	}
	var out struct {
		SessionID   string `json:"session_id"`
		GuestServer string `json:"guest_cluster_server"`
		GuestCA     string `json:"guest_cluster_ca"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.SessionID == "" {
		return nil, nil, errors.New("the Supervisor login returned no session token")
	}
	cfg := kubeclient.Config{
		Server: supervisorAPI(sup.Hostname()), Token: out.SessionID,
		Describe: "vSphere SSO session for " + user,
	}
	if caFile != "" {
		if cfg.CAData, err = fileguard.Read(caFile, 4<<20, false); err != nil {
			return nil, nil, err
		}
	}
	if guest != "" {
		if out.GuestServer == "" {
			return nil, nil, fmt.Errorf("the Supervisor returned no address for workload cluster %s/%s", ns, guest)
		}
		host := out.GuestServer
		if !strings.Contains(strings.TrimPrefix(strings.TrimPrefix(host, "["), "]"), ":") || strings.HasSuffix(host, "]") {
			host += ":6443"
		}
		cfg.Server = "https://" + strings.TrimPrefix(host, "https://")
		cfg.CAData = pemOrBase64(out.GuestCA)
		if len(cfg.CAData) == 0 {
			return nil, nil, errors.New("the Supervisor returned no CA for the workload cluster; refusing to connect unverified")
		}
	}
	var notes Notes
	if exp := jwtExpiry(out.SessionID); !exp.IsZero() {
		notes = append(notes, "vSphere session token valid until "+exp.UTC().Format(time.RFC3339)+"; Krino logs in again on every run")
	}
	c, err := kubeclient.New(cfg)
	return c, notes, err
}

// supervisorAPI is where a Supervisor serves Kubernetes; a variable so
// tests can move it.
var supervisorAPI = func(host string) string { return "https://" + host + ":6443" }

// tlsClient is an HTTP client trusting the system roots plus an optional CA
// file. Verification is never turned off here.
func tlsClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return cloudHTTP, nil
	}
	ca, err := fileguard.Read(caFile, 4<<20, false)
	if err != nil {
		return nil, err
	}
	return kubeclient.HTTPClient(ca, 30*time.Second)
}

// pemOrBase64 accepts a CA given as PEM or as base64-encoded PEM; the
// Supervisor's encoding is not documented.
func pemOrBase64(s string) []byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "-----BEGIN") {
		return []byte(s)
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && strings.Contains(string(b), "-----BEGIN") {
		return b
	}
	return nil
}

// jwtExpiry reads the exp claim of a JWT without verifying it; it is only
// used to tell the operator when the session ends.
func jwtExpiry(tok string) time.Time {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Exp == 0 {
		return time.Time{}
	}
	return time.Unix(c.Exp, 0)
}
