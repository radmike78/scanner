// Package kubeclient is a minimal, read-mostly Kubernetes API client.
//
// Krino needs a handful of calls: list objects, ask "can I", and read a
// cluster's version. Those are plain HTTPS, so this package speaks them with
// the standard library rather than pulling in client-go, which would be most
// of the binary for four endpoints. It supports the credential forms
// kubeconfigs actually contain: bearer tokens, token files, client
// certificates, and exec credential plugins (how EKS, AKS with Entra, and GKE
// kubeconfigs authenticate).
//
// The API server must use verified TLS.
package kubeclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config is how to reach one cluster.
type Config struct {
	Server string
	// Controller clients constrain page sizes and reject redirects.
	// Direct disables inherited proxies and compressed responses on isolated readers.
	Direct          bool
	ResponseLimit   int64
	RejectRedirects bool
	CAData          []byte
	// Insecure is retained for compatibility. New refuses this setting.
	Insecure bool
	// Token is a static bearer token.
	Token string
	// TokenSource returns a bearer token, refreshed as needed (cloud tokens
	// expire in minutes).
	TokenSource func(ctx context.Context) (string, time.Time, error)
	CertData    []byte
	KeyData     []byte
	ServerName  string
	Timeout     time.Duration
	// Describe says, for reports, which identity this config presents.
	Describe string
}

// Client talks to one cluster.
type Client struct {
	cfg  Config
	http *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// New builds a client.
func New(cfg Config) (*Client, error) {
	if cfg.Server == "" {
		return nil, errors.New("no API server address")
	}
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected an HTTPS API server URL without credentials, query or fragment")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if len(cfg.CAData) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CAData) {
			return nil, errors.New("the cluster CA data contains no usable certificate")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.Insecure {
		return nil, errors.New("unverified Kubernetes TLS is disabled, configure the cluster CA")
	}
	if len(cfg.CertData) > 0 {
		pair, err := tls.X509KeyPair(cfg.CertData, cfg.KeyData)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	if cfg.Direct {
		tr.Proxy = nil
		tr.DisableCompression = true
		tr.DisableKeepAlives = true
		tr.MaxResponseHeaderBytes = 16384
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	hc := &http.Client{Transport: tr, Timeout: cfg.Timeout}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{cfg: cfg, http: hc}, nil
}

// Unverified reports whether the server's identity was not checked.
func (c *Client) Unverified() bool { return c.cfg.Insecure }

// Server is the API server address.
func (c *Client) Server() string { return c.cfg.Server }

// Identity describes the credential in use, for reports.
func (c *Client) Identity() string { return c.cfg.Describe }

func (c *Client) bearer(ctx context.Context) (string, error) {
	if c.cfg.TokenSource == nil {
		return c.cfg.Token, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && (c.expires.IsZero() || time.Until(c.expires) > time.Minute) {
		return c.token, nil
	}
	tok, exp, err := c.cfg.TokenSource(ctx)
	if err != nil {
		return "", &CredentialError{err}
	}
	c.token, c.expires = tok, exp
	return tok, nil
}

// StatusError is a non-2xx answer from the API server.
type StatusError struct {
	Code    int
	Message string
	Path    string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Path, e.Code, e.Message)
}

// IsForbidden reports an authorization refusal.
func IsForbidden(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusForbidden
}

// IsNotFound reports a missing resource or API.
func IsNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusNotFound
}

// IsUnauthorized reports a rejected credential.
func IsUnauthorized(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == http.StatusUnauthorized
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.cfg.Server, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "krino")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		if method == http.MethodPatch {
			req.Header.Set("Content-Type", "application/merge-patch+json")
		}
	}
	tok, err := c.bearer(ctx)
	if err != nil {
		return err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limit := c.cfg.ResponseLimit
	if limit <= 0 || limit > 256<<20 {
		limit = 256 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(raw)) > limit {
		return errors.New("API response exceeded byte budget")
	}
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var st struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &st)
		msg := st.Message
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
			if len(msg) > 200 {
				msg = msg[:200]
			}
		}
		return &StatusError{Code: resp.StatusCode, Message: msg, Path: path}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Get fetches one path into out.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// Create posts a body and decodes the answer. Only used for review objects,
// which the API server evaluates and does not store.
func (c *Client) Create(ctx context.Context, path string, body, out any) error {
	return c.do(ctx, http.MethodPost, path, body, out)
}

// List returns every item at a collection path, following pagination, as
// raw JSON objects with their apiVersion and kind filled in.
func (c *Client) List(ctx context.Context, path string) ([]json.RawMessage, error) {
	var out []json.RawMessage
	cont := ""
	for {
		p := path + "?limit=500"
		if cont != "" {
			p += "&continue=" + url.QueryEscape(cont)
		}
		var page struct {
			APIVersion string            `json:"apiVersion"`
			Kind       string            `json:"kind"`
			Items      []json.RawMessage `json:"items"`
			Metadata   struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
		}
		if err := c.Get(ctx, p, &page); err != nil {
			return nil, err
		}
		kind := strings.TrimSuffix(page.Kind, "List")
		for _, it := range page.Items {
			out = append(out, withKind(it, page.APIVersion, kind))
		}
		if page.Metadata.Continue == "" {
			return out, nil
		}
		cont = page.Metadata.Continue
	}
}

// withKind fills apiVersion and kind, which list responses omit per item.
func withKind(raw json.RawMessage, apiVersion, kind string) json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	if _, ok := m["kind"]; !ok {
		m["kind"], _ = json.Marshal(kind)
	}
	if _, ok := m["apiVersion"]; !ok {
		m["apiVersion"], _ = json.Marshal(apiVersion)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return b
}

// Version is the API server's /version answer.
type Version struct {
	GitVersion string `json:"gitVersion"`
	Platform   string `json:"platform"`
}

// ServerVersion reads /version.
func (c *Client) ServerVersion(ctx context.Context) (Version, error) {
	var v Version
	return v, c.Get(ctx, "/version", &v)
}

// Groups returns the API groups the server serves, so checks for OpenShift
// routes or Gateway API objects are only made where those APIs exist.
func (c *Client) Groups(ctx context.Context) (map[string]bool, error) {
	var g struct {
		Groups []struct {
			Name string `json:"name"`
		} `json:"groups"`
	}
	if err := c.Get(ctx, "/apis", &g); err != nil {
		return nil, err
	}
	out := map[string]bool{"": true}
	for _, x := range g.Groups {
		out[x.Name] = true
	}
	return out, nil
}

// Access is one "can I" question.
type Access struct {
	Verb      string
	Group     string
	Resource  string
	Namespace string // empty means all namespaces / cluster scope
	Name      string
}

// CanI asks the API server whether this identity may perform an action, via
// a SelfSubjectAccessReview. The review is evaluated, not stored, and every
// identity may create one about itself.
func (c *Client) CanI(ctx context.Context, a Access) (bool, string, error) {
	// "pods/exec" is resource pods, subresource exec. RBAC happens to match
	// the joined form too, but webhook authorizers (OpenShift, Rancher,
	// cloud IAM) see the attributes as given.
	resource, sub, _ := strings.Cut(a.Resource, "/")
	body := map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SelfSubjectAccessReview",
		"spec": map[string]any{
			"resourceAttributes": map[string]string{
				"verb": a.Verb, "group": a.Group, "resource": resource,
				"subresource": sub, "namespace": a.Namespace, "name": a.Name,
			},
		},
	}
	var out struct {
		Status struct {
			Allowed bool   `json:"allowed"`
			Denied  bool   `json:"denied"`
			Reason  string `json:"reason"`
		} `json:"status"`
	}
	if err := c.Create(ctx, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", body, &out); err != nil {
		return false, "", err
	}
	return out.Status.Allowed, out.Status.Reason, nil
}

// WhoAmI asks the server which identity it sees, via SelfSubjectReview
// (Kubernetes 1.28+). Older servers answer 404, which is reported as unknown.
func (c *Client) WhoAmI(ctx context.Context) (string, []string, error) {
	body := map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}
	var out struct {
		Status struct {
			UserInfo struct {
				Username string   `json:"username"`
				Groups   []string `json:"groups"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if err := c.Create(ctx, "/apis/authentication.k8s.io/v1/selfsubjectreviews", body, &out); err != nil {
		return "", nil, err
	}
	return out.Status.UserInfo.Username, out.Status.UserInfo.Groups, nil
}

// HTTPClient is a plain HTTPS client that trusts only the given PEM CA
// bundle, for platform APIs (Prism Central, a vSphere Supervisor, Rancher)
// that sit beside the Kubernetes API.
func HTTPClient(caPEM []byte, timeout time.Duration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the CA file contains no usable certificate")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// CredentialError means no credential could be produced locally (a missing
// token file, a failed exec plugin, a cloud token exchange refused); the
// API server was never asked.
type CredentialError struct{ Err error }

func (e *CredentialError) Error() string { return "obtaining a cluster token: " + e.Err.Error() }
func (e *CredentialError) Unwrap() error { return e.Err }
