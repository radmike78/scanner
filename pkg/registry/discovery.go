package registry

// Read-only Distribution metadata. Only an administrator's private policy can
// select an origin. No ambient credentials, redirects, blob layers or writes.
import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/radmike78/scanner/internal/privatefile"
)

type Connection struct {
	CatalogHost       string        `json:"catalog_host,omitempty"`
	CatalogProject    string        `json:"catalog_project,omitempty"`
	CatalogAPI        string        `json:"catalog_api,omitempty"`
	CatalogCredential string        `json:"catalog_credential_file,omitempty"`
	TokenService      *TokenService `json:"token_service,omitempty"`
	ID                string        `json:"id"`
	Tenant            string        `json:"tenant"`
	Host              string        `json:"host"`
	Repositories      []string      `json:"repositories"`
	Catalog           bool          `json:"catalog"`
	Credential        string        `json:"credential_file,omitempty"`
	PullSecret        string        `json:"pull_secret,omitempty"`
	CA                string        `json:"ca_file,omitempty"`
	Rate              int           `json:"requests_per_second"`
	Page              int           `json:"page_size"`
	Interval          int           `json:"interval_seconds"`
}
type Image struct {
	Tag      string `json:"tag"`
	Digest   string `json:"digest"`
	Platform string `json:"platform"`
	Index    string `json:"index,omitempty"`
}
type Repository struct {
	Name   string  `json:"name"`
	State  string  `json:"state"`
	Images []Image `json:"images"`
}
type Discovery struct {
	ID           string       `json:"id"`
	Host         string       `json:"host"`
	State        string       `json:"state"`
	Repositories []Repository `json:"repositories"`
}
type credential struct {
	CatalogAPI   string        `json:"catalog_api,omitempty"`
	TokenService *TokenService `json:"token_service,omitempty"`
	Host         string        `json:"host"`
	Username     string        `json:"username"`
	Password     string        `json:"password"`
	Token        string        `json:"token"`
}
type receiver struct {
	exchanged scopedToken
	renewed   bool
	policy    Connection
	client    *http.Client
	auth      credential
	next      time.Time
	remaining int
}

var (
	slotID        = regexp.MustCompile("^[a-z][a-z0-9_-]{0,47}$")
	tagID         = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")
	platformID    = regexp.MustCompile("^[a-z0-9][a-z0-9_.-]{0,31}$")
	shaID         = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
	badConnection = errors.New("invalid registry policy or credential")
)

func repoValid(host, repo string) bool {
	r, e := name.NewRepository(host+"/"+repo, name.StrictValidation)
	return e == nil && !strings.HasPrefix(repo, "/") && !strings.HasSuffix(repo, "/") && r.RepositoryStr() == repo && !strings.Contains(repo, "//") && !strings.Contains("/"+repo+"/", "/../") && !strings.Contains("/"+repo+"/", "/./")
}
func (c Connection) Valid() bool {
	if !slotID.MatchString(c.ID) || !slotID.MatchString(c.Tenant) || c.Host != strings.ToLower(c.Host) || strings.ContainsAny(c.Host, "/?#@%\\") || len(c.Host) > 253 || c.Rate < 1 || c.Rate > 50 || c.Page < 1 || c.Page > 100 || c.Interval < 60 || c.Interval > 86400 || len(c.Repositories) == 0 || len(c.Repositories) > 100 || c.Credential != "" && c.PullSecret != "" {
		return false
	}
	if !c.validCatalog() {
		return false
	}
	if c.TokenService != nil && (!c.TokenService.valid() || c.Catalog && c.CatalogAPI == "" || c.Credential == "" || c.PullSecret != "") {
		return false
	}
	if _, err := credentialScope("https://" + c.Host); err != nil {
		return false
	}
	for i, r := range c.Repositories {
		if !repoValid(c.Host, r) || slices.Contains(c.Repositories[:i], r) || !c.validNamespace(r) {
			return false
		}
	}
	return true
}
func (c Connection) connect() (*receiver, error) {
	if !c.Valid() {
		return nil, badConnection
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CA != "" {
		b, e := privatefile.Read(c.CA, 256<<10)
		t.RootCAs = x509.NewCertPool()
		if e != nil || !t.RootCAs.AppendCertsFromPEM(b) {
			return nil, badConnection
		}
	}
	var a credential
	if c.Credential != "" {
		b, e := privatefile.Read(c.Credential, 16384)
		if e != nil || json.Unmarshal(b, &a, json.RejectUnknownMembers(true)) != nil || a.Host != c.Host || a.CatalogAPI != "" || strings.ContainsAny(a.Username, ":\r\n") || strings.ContainsAny(a.Token, " \r\n") || !(a.Token != "" && a.Username == "" && a.Password == "" || a.Token == "" && a.Username != "" && a.Password != "") {
			return nil, badConnection
		}
		// A rotating credential can neither opt into a token service nor
		// reroute an existing Basic login on its own.
		if c.TokenService != nil {
			if a.TokenService == nil || *a.TokenService != *c.TokenService || a.Username == "" {
				return nil, badConnection
			}
		} else if a.TokenService != nil {
			return nil, badConnection
		}
	} else if c.PullSecret != "" {
		entries, e := LoadPullSecret(c.PullSecret)
		entry, ok := entries[Normalize(c.Host)]
		if e != nil || !ok || entry.Username == "" || entry.Password == "" {
			return nil, badConnection
		}
		a.Username, a.Password = entry.Username, entry.Password
	}
	tr := &http.Transport{TLSClientConfig: t, DisableCompression: true, MaxResponseHeaderBytes: 16384, MaxConnsPerHost: 1, IdleConnTimeout: 5 * time.Second}
	return &receiver{policy: c, auth: a, remaining: 256, client: &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

const incomplete = "incomplete"

func (r *receiver) get(ctx context.Context, path string) ([]byte, http.Header, string) {
	return r.request(ctx, path, 1<<20, nil, nil, nil)
}
func (r *receiver) reserve(ctx context.Context) bool {
	if r.remaining == 0 || ctx.Err() != nil {
		return false
	}
	r.remaining--
	if wait := time.Until(r.next); wait > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
	r.next = time.Now().Add(time.Second / time.Duration(r.policy.Rate))
	return true
}

func (r *receiver) request(ctx context.Context, path string, limit int64, cached *cachedLayer, hosts []string, dst io.Writer) ([]byte, http.Header, string) {
	bearer := r.auth.Token
	reused := false
	if r.auth.TokenService != nil {
		cachedToken := r.exchanged

		token, state := r.exchange(ctx, path)
		if state != "" {
			return nil, nil, state
		}
		bearer = token
		reused = cachedToken == r.exchanged
	}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+r.policy.Host+path, nil)
	if e != nil {
		return nil, nil, incomplete
	}
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/json, application/octet-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	} else if r.auth.Username != "" {
		req.SetBasicAuth(r.auth.Username, r.auth.Password)
	}
	if cached != nil {
		req.Header.Set("If-None-Match", cached.etag)
	}
	resp, state := r.read(req, r.exchanged.until)
	if state != "" {
		return nil, nil, state
	}
	// Recover once if a cached pull token was retired early. Only reuse the
	// pinned service, exact pull scope, request budget and deadline. Do not
	// react to a challenge URL, retry a fresh denial or replay a redirected GET.
	if resp.StatusCode == http.StatusUnauthorized && reused && !r.renewed {
		_ = resp.Body.Close()
		r.renewed = true
		r.exchanged = scopedToken{}
		renewed, status := r.exchange(ctx, path)
		if status != "" {
			return nil, nil, status
		}
		req = req.Clone(ctx)
		req.Header.Set("Authorization", "Bearer "+renewed)
		resp, state = r.read(req, r.exchanged.until)
		if state != "" {
			return nil, nil, state
		}
	}
	// Discovery and manifests never follow redirects. A blob redirect
	// requires an exact administrator-approved HTTPS authority. Start a
	// separate GET without auth, cookies, conditional headers or Referer.
	if len(hosts) > 0 && (resp.StatusCode == 302 || resp.StatusCode == 307 || resp.StatusCode == 308) {
		_ = resp.Body.Close()
		location := resp.Header.Get("Location")
		u, err := url.Parse(location)
		if err != nil || len(location) > 4096 || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Path == "" || !slices.Contains(hosts, u.Host) || strings.ContainsAny(u.Path, "\\\r\n") || strings.Contains("/"+u.Path+"/", "/../") {
			return nil, nil, incomplete
		}
		next, err := http.NewRequestWithContext(ctx, "GET", location, nil)
		if err != nil {
			return nil, nil, incomplete
		}
		resp, state = r.read(next, time.Time{})
		if state != "" {
			return nil, nil, state
		}
		cached = nil
		if resp.StatusCode != 200 {
			_ = resp.Body.Close()
			return nil, nil, incomplete
		}
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 304:
		if cached == nil || !time.Now().Before(cached.until) || resp.Header.Get("ETag") != cached.etag || int64(len(cached.data)) != limit {
			return nil, nil, incomplete
		}
		if dst != nil {
			if _, err := dst.Write(cached.data); err != nil {
				return nil, nil, incomplete
			}
		}
		return cached.data, resp.Header, ""
	case 401:
		return nil, nil, "authentication_failed"
	case 403:
		return nil, nil, "forbidden"
	case 200:
	default:
		return nil, nil, incomplete
	}
	if resp.ContentLength > limit || resp.Header.Get("Content-Encoding") != "" {
		return nil, nil, incomplete
	}
	if dst != nil {
		n, err := io.Copy(dst, io.LimitReader(resp.Body, limit+1))
		if err != nil || n != limit {
			return nil, nil, incomplete
		}
		return nil, resp.Header, ""
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, nil, incomplete
	}
	return b, resp.Header, ""
}
func (r *receiver) list(ctx context.Context, repo string) ([]string, string) {
	p := "/v2/_catalog"
	if repo != "" {
		p = "/v2/" + repo + "/tags/list"
	}
	var out []string
	last := ""
	for range 32 {
		b, h, state := r.get(ctx, fmt.Sprintf("%s?n=%d&last=%s", p, r.policy.Page, url.QueryEscape(last)))
		if state != "" {
			return out, state
		}
		var page struct {
			Name         string   `json:"name"`
			Tags         []string `json:"tags"`
			Repositories []string `json:"repositories"`
		}
		if json.Unmarshal(b, &page) != nil {
			return out, incomplete
		}
		items := page.Repositories
		if repo != "" {
			if page.Name != repo {
				return out, incomplete
			}
			items = page.Tags
		}
		if items == nil || len(items) > r.policy.Page {
			return out, incomplete
		}
		for _, s := range items {
			if s == "" || repo == "" && !repoValid(r.policy.Host, s) || repo != "" && !tagID.MatchString(s) || slices.Contains(out, s) || len(out) >= 256 {
				return out, incomplete
			}
			out = append(out, s)
			last = s
		}
		// Regenerate the continuation on our pinned origin. Never follow Link URLs.
		if h.Get("Link") == "" && len(items) < r.policy.Page {
			return out, ""
		}
		if len(items) == 0 {
			return out, incomplete
		}
	}
	return out, incomplete
}

type descriptor struct {
	Media       string            `json:"mediaType"`
	Annotations map[string]string `json:"annotations"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *platformInfo     `json:"platform"`
}
type platformInfo struct {
	OS      string `json:"os"`
	Arch    string `json:"architecture"`
	Variant string `json:"variant"`
}

func (r *receiver) resolve(ctx context.Context, repo, tag, index string, d descriptor) ([]Image, string) {
	ref := tag
	if index != "" {
		if !shaID.MatchString(d.Digest) || d.Platform == nil {
			return nil, incomplete
		}
		ref = d.Digest
	}
	base := "/v2/" + repo
	b, h, state := r.get(ctx, base+"/manifests/"+ref)
	if state != "" {
		return nil, state
	}
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	if reported := h.Get("Docker-Content-Digest"); reported != "" && reported != hash || index != "" && (hash != ref || int64(len(b)) != d.Size) {
		return nil, incomplete
	}
	var m struct {
		Schema   int          `json:"schemaVersion"`
		Config   descriptor   `json:"config"`
		Children []descriptor `json:"manifests"`
		Layers   []descriptor `json:"layers"`
	}
	if json.Unmarshal(b, &m) != nil || m.Schema != 2 {
		return nil, incomplete
	}
	if len(m.Children) > 0 {
		if index != "" || len(m.Children) > 16 || m.Config.Digest != "" {
			return nil, incomplete
		}
		runnable, ok := platformDescriptors(m.Children)
		if !ok {
			return nil, incomplete
		}
		var images []Image
		for _, child := range runnable {
			sub, s := r.resolve(ctx, repo, tag, hash, child)
			if s != "" {
				return images, incomplete
			}
			images = append(images, sub...)
		}
		return images, ""
	}
	if !shaID.MatchString(m.Config.Digest) || m.Layers == nil {
		return nil, incomplete
	}
	b, _, state = r.get(ctx, base+"/blobs/"+m.Config.Digest)
	if state != "" {
		return nil, state
	}
	var info platformInfo
	if int64(len(b)) != m.Config.Size || fmt.Sprintf("sha256:%x", sha256.Sum256(b)) != m.Config.Digest || json.Unmarshal(b, &info) != nil || !platformID.MatchString(info.OS) || !platformID.MatchString(info.Arch) || info.OS == "unknown" || info.Arch == "unknown" {
		return nil, incomplete
	}
	if d.Platform != nil {
		x := d.Platform
		if x.OS != info.OS || x.Arch != info.Arch || x.Variant != "" && info.Variant != "" && x.Variant != info.Variant {
			return nil, incomplete
		}
		if x.Variant != "" {
			info.Variant = x.Variant
		}
	}
	platform := info.OS + "/" + info.Arch
	if info.Variant != "" {
		if !platformID.MatchString(info.Variant) {
			return nil, incomplete
		}
		platform += "/" + info.Variant
	}
	return []Image{{Tag: tag, Digest: hash, Index: index, Platform: platform}}, ""
}

// Discover reads manifests and verifies small configuration blobs, never layers.
func (c Connection) Discover(ctx context.Context) Discovery {
	out := Discovery{ID: c.ID, Host: c.Host, State: "configuration_error", Repositories: []Repository{}}
	r, e := c.connect()
	if e != nil {
		return out
	}
	defer r.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	names := slices.Clone(c.Repositories)
	out.State = "connected"
	if c.CatalogAPI != "" {
		var state string
		names, state = r.vendorRepositories(ctx)
		if state != "" {
			out.State = state
			return out
		}
		// Only these exact repositories can request individual pull tokens.
		r.policy.Repositories = names
	} else if c.Catalog {
		list, state := r.list(ctx, "")
		names = nil
		for _, s := range list {
			for _, p := range c.Repositories {
				if s == p || strings.HasPrefix(s, p+"/") {
					names = append(names, s)
					break
				}
			}
		}
		if state != "" {
			out.State = state
		}
	}
	if len(names) == 0 && out.State == "connected" {
		out.State = "empty"
	}
	for _, n := range names {
		repo := Repository{Name: n, State: "connected", Images: []Image{}}
		tags, status := r.list(ctx, n)
		if status == "" {
			for _, tag := range tags {
				images, s := r.resolve(ctx, n, tag, "", descriptor{})
				repo.Images = append(repo.Images, images...)
				if s != "" {
					status = s
					break
				}
			}
		}
		if status != "" {
			repo.State = status
			out.State = incomplete
			if len(names) == 1 && len(repo.Images) == 0 {
				out.State = status
			}
		}
		out.Repositories = append(out.Repositories, repo)
	}
	return out
}

// BuildKit commonly places attestations beside platform images in an OCI
// index. Identify only explicit non-platform sidecars with a subject in the
// same index. No attestation content is fetched or treated as verified.
func platformDescriptors(children []descriptor) ([]descriptor, bool) {
	images := make(map[string]bool)
	var runnable []descriptor
	var subjects []string
	for _, d := range children {
		if _, duplicate := images[d.Digest]; duplicate || d.Platform == nil || !shaID.MatchString(d.Digest) || d.Size <= 0 {
			return nil, false
		}
		p := d.Platform
		kind := d.Annotations["vnd.docker.reference.type"]
		if kind == "attestation-manifest" {
			if p.OS != "unknown" || p.Arch != "unknown" || p.Variant != "" || d.Media != oci+"manifest.v1+json" {
				return nil, false
			}
			subjects = append(subjects, d.Annotations["vnd.docker.reference.digest"])
			images[d.Digest] = false
			continue
		}
		if p.OS == "unknown" || p.Arch == "unknown" {
			return nil, false
		}
		images[d.Digest] = true
		runnable = append(runnable, d)
	}
	for _, subject := range subjects {
		if !images[subject] {
			return nil, false
		}
	}
	return runnable, len(runnable) > 0
}
