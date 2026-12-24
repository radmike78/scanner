package integrate

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/radmike78/scanner/internal/fileguard"
)

// Image is one image found in a registry: a repository, the digest a set
// of its tags point at, and those tags.
type Image struct {
	Repository string   `json:"repository"` // host/path
	Digest     string   `json:"digest"`
	Tags       []string `json:"tags"`
}

// Ref is the image's digest reference, what gets scanned.
func (i Image) Ref() string { return i.Repository + "@" + i.Digest }

// Discovery is what listing a registry found.
type Discovery struct {
	Provider     string   `json:"provider"`
	Repositories []string `json:"repositories"`
	Images       []Image  `json:"images"`
	// Gaps are what could not be listed and why.
	Gaps []string `json:"gaps,omitempty"`
}

// Registry providers. Each lists repositories the way that registry allows
// a read-only credential to.
const (
	ProviderCatalog   = "catalog"   // the OCI distribution catalog: Quay, ACR, Artifactory, distribution, Zot
	ProviderHarbor    = "harbor"    // Harbor's API (its catalog is administrators only)
	ProviderDockerHub = "dockerhub" // Docker Hub's API (no catalog)
	ProviderGHCR      = "ghcr"      // GitHub's packages API (no catalog)
	ProviderECR       = "ecr"       // ECR DescribeRepositories
	ProviderGAR       = "gar"       // Artifact Registry's API
	ProviderList      = "list"      // only the repositories named in settings
)

// discoveryHTTP and the provider API bases are variables so tests can
// point them at local servers.
var (
	discoveryHTTP  = &http.Client{Timeout: 60 * time.Second}
	dockerHubAPI   = "https://hub.docker.com"
	githubAPI      = "https://api.github.com"
	garAPI         = "https://artifactregistry.googleapis.com"
	ecrAPIEndpoint = func(region string) string { return "https://api.ecr." + region + ".amazonaws.com/" }
	harborScheme   = "https"
)

// Discover lists a registry integration's repositories, their tags and
// the digests those tags point at. kc authenticates registry requests.
func Discover(ctx context.Context, in Integration, all []Integration, kc authn.Keychain) (*Discovery, error) {
	if in.Kind != KindRegistry {
		return nil, fmt.Errorf("%s is a %s integration, not a registry", in.Name, in.Kind)
	}
	host, prefix := splitEndpoint(in.Endpoint)
	d := &Discovery{Provider: providerFor(ctx, in, host)}
	opts, err := remoteOptions(ctx, in, kc)
	if err != nil {
		return nil, err
	}

	patterns := splitList(in.Setting("repositories"))
	var repos []string
	if d.Provider == ProviderList {
		if len(patterns) == 0 {
			return nil, fmt.Errorf("provider list needs --set repositories=team/app,team/api")
		}
		repos = patterns
	} else {
		repos, err = listRepositories(ctx, d.Provider, in, all, host, prefix, opts)
		if err != nil {
			if len(patterns) == 0 {
				return nil, fmt.Errorf("listing repositories (%s): %w; name them instead with --set repositories=...", d.Provider, err)
			}
			// Listing is refused but repositories are named: use them as
			// given, and say what could not be discovered.
			d.Gaps = append(d.Gaps, fmt.Sprintf("repositories could not be listed (%v): only the %d named in settings were scanned", err, len(patterns)))
			repos = literal(patterns)
		}
	}
	repos = filterRepos(repos, prefix, patterns)
	sort.Strings(repos)
	d.Repositories = repos

	tagRE := regexp.MustCompile(".*")
	if t := in.Setting("tags"); t != "" {
		if tagRE, err = regexp.Compile("^(?:" + t + ")$"); err != nil {
			return nil, fmt.Errorf("tags: %w", err)
		}
	}
	maxTags := 10
	if s := in.Setting("max_tags"); s != "" {
		if maxTags, err = strconv.Atoi(s); err != nil || maxTags < 1 {
			return nil, fmt.Errorf("max_tags must be a positive number")
		}
	}

	type work struct{ repo, tag string }
	var jobs []work
	for _, r := range repos {
		ref, err := name.NewRepository(host + "/" + r)
		if err != nil {
			d.Gaps = append(d.Gaps, fmt.Sprintf("%s: %v", r, err))
			continue
		}
		tags, err := remote.List(ref, opts...)
		if err != nil {
			d.Gaps = append(d.Gaps, fmt.Sprintf("tags of %s could not be listed: %v", r, err))
			continue
		}
		for _, t := range newestTags(tags, tagRE, maxTags) {
			jobs = append(jobs, work{r, t})
		}
	}

	// Resolve tags to digests eight at a time. HEAD requests do not count
	// against Docker Hub's pull limits.
	type result struct {
		repo, tag, digest string
		err               error
	}
	results := make([]result, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j work) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ref, err := name.ParseReference(host + "/" + j.repo + ":" + j.tag)
			if err != nil {
				results[i] = result{err: err}
				return
			}
			desc, err := remote.Head(ref, opts...)
			if err != nil {
				results[i] = result{repo: j.repo, tag: j.tag, err: err}
				return
			}
			results[i] = result{j.repo, j.tag, desc.Digest.String(), nil}
		}(i, j)
	}
	wg.Wait()
	byDigest := map[string]*Image{}
	var order []string
	for _, r := range results {
		if r.err != nil {
			d.Gaps = append(d.Gaps, fmt.Sprintf("%s:%s could not be resolved: %v", r.repo, r.tag, r.err))
			continue
		}
		key := r.repo + "@" + r.digest
		img, ok := byDigest[key]
		if !ok {
			img = &Image{Repository: host + "/" + r.repo, Digest: r.digest}
			byDigest[key] = img
			order = append(order, key)
		}
		img.Tags = append(img.Tags, r.tag)
	}
	sort.Strings(order)
	for _, k := range order {
		d.Images = append(d.Images, *byDigest[k])
	}
	return d, nil
}

// splitEndpoint separates "quay.io/acme" into the host and a repository
// prefix, which also acts as a namespace and a default filter.
func splitEndpoint(endpoint string) (host, prefix string) {
	e := strings.TrimPrefix(strings.TrimPrefix(endpoint, "https://"), "http://")
	host, prefix, _ = strings.Cut(strings.TrimSuffix(e, "/"), "/")
	switch host {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		host = "index.docker.io"
	}
	return host, prefix
}

// providerFor picks how to list repositories: the provider setting, or
// what the host is known to be, or a probe for Harbor's API.
func providerFor(ctx context.Context, in Integration, host string) string {
	if p := in.Setting("provider"); p != "" {
		return p
	}
	switch {
	case host == "index.docker.io":
		return ProviderDockerHub
	case host == "ghcr.io":
		return ProviderGHCR
	case ecrHost.MatchString(host):
		return ProviderECR
	case garHost.MatchString(host):
		return ProviderGAR
	case strings.HasSuffix(host, "gitlab.com") || strings.Contains(host, "gitlab"):
		// GitLab's registry has no catalog and its API does not accept a
		// read_registry deploy token: repositories must be named.
		return ProviderList
	}
	if isHarbor(ctx, in, host) {
		return ProviderHarbor
	}
	return ProviderCatalog
}

func isHarbor(ctx context.Context, in Integration, host string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, harborScheme+"://"+host+"/api/v2.0/systeminfo", nil)
	if err != nil {
		return false
	}
	client, err := providerClient(in)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var info struct {
		HarborVersion string `json:"harbor_version"`
	}
	return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&info) == nil && info.HarborVersion != ""
}

// listRepositories returns repository paths (without the host).
func listRepositories(ctx context.Context, provider string, in Integration, all []Integration, host, prefix string, opts []remote.Option) ([]string, error) {
	switch provider {
	case ProviderCatalog:
		reg, err := name.NewRegistry(host)
		if err != nil {
			return nil, err
		}
		return remote.Catalog(ctx, reg, opts...)
	case ProviderHarbor:
		return harborRepos(ctx, in, host, prefix)
	case ProviderDockerHub:
		return dockerHubRepos(ctx, in, namespaceOf(in, prefix))
	case ProviderGHCR:
		return ghcrRepos(ctx, in, namespaceOf(in, prefix))
	case ProviderECR:
		return ecrRepos(ctx, credentialsFor(in, all), host)
	case ProviderGAR:
		return garRepos(ctx, credentialsFor(in, all), host, prefix)
	}
	return nil, fmt.Errorf("unknown provider %q (catalog, harbor, dockerhub, ghcr, ecr, gar or list)", provider)
}

func namespaceOf(in Integration, prefix string) string {
	if ns := in.Setting("namespace"); ns != "" {
		return ns
	}
	ns, _, _ := strings.Cut(prefix, "/")
	return ns
}

// credentialsFor is the integration holding cloud credentials for a
// registry: the one named by via (an eks, aks or gke integration), or the
// registry integration itself.
func credentialsFor(in Integration, all []Integration) Integration {
	if via := in.Setting("via"); via != "" {
		for _, o := range all {
			if o.Name == via {
				return o
			}
		}
	}
	return in
}

// pageJSON fetches JSON with a request builder applied (auth headers).
func pageJSON(ctx context.Context, client *http.Client, method, u string, body []byte, prepare func(*http.Request), out any) (http.Header, error) {
	var rd *bytes.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if prepare != nil {
		prepare(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	raw, err := readBody(resp)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, httpErr(method+" "+u, resp, raw)
	}
	return resp.Header, json.Unmarshal(raw, out)
}

// harborRepos lists the projects the credential can see, then their
// repositories. A Harbor robot account needs the "List Repository"
// permission beside "Pull Repository".
func harborRepos(ctx context.Context, in Integration, host, prefix string) ([]string, error) {
	client, err := providerClient(in)
	if err != nil {
		return nil, err
	}
	auth := func(r *http.Request) {
		if c, err := registryAuth(in); err == nil && c.Username != "" {
			r.SetBasicAuth(c.Username, c.Password)
		}
	}
	base := harborScheme + "://" + host + "/api/v2.0"
	var projects []string
	if p, _, _ := strings.Cut(prefix, "/"); p != "" {
		projects = []string{p}
	} else {
		for page := 1; page < 1000; page++ {
			var ps []struct {
				Name string `json:"name"`
			}
			if _, err := pageJSON(ctx, client, http.MethodGet, fmt.Sprintf("%s/projects?page=%d&page_size=100", base, page), nil, auth, &ps); err != nil {
				return nil, err
			}
			for _, p := range ps {
				projects = append(projects, p.Name)
			}
			if len(ps) < 100 {
				break
			}
		}
	}
	var out []string
	for _, p := range projects {
		for page := 1; page < 1000; page++ {
			var rs []struct {
				Name string `json:"name"`
			}
			if _, err := pageJSON(ctx, client, http.MethodGet, fmt.Sprintf("%s/projects/%s/repositories?page=%d&page_size=100", base, url.PathEscape(p), page), nil, auth, &rs); err != nil {
				return nil, fmt.Errorf("project %s: %w", p, err)
			}
			for _, r := range rs {
				out = append(out, r.Name) // already "project/repository"
			}
			if len(rs) < 100 {
				break
			}
		}
	}
	return out, nil
}

// dockerHubRepos lists a Docker Hub namespace. With a username and access
// token it logs in first (private repositories); without, it sees the
// public ones.
func dockerHubRepos(ctx context.Context, in Integration, namespace string) ([]string, error) {
	if namespace == "" {
		return nil, fmt.Errorf("Docker Hub needs a namespace: --set namespace=ORG or an endpoint like docker.io/ORG")
	}
	var bearer string
	if c, err := registryAuth(in); err == nil && c.Username != "" {
		body, _ := json.Marshal(map[string]string{"username": c.Username, "password": c.Password})
		var tok struct {
			Token string `json:"token"`
		}
		if _, err := pageJSON(ctx, discoveryHTTP, http.MethodPost, dockerHubAPI+"/v2/users/login", body, func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
		}, &tok); err != nil {
			return nil, fmt.Errorf("Docker Hub login: %w", err)
		}
		bearer = tok.Token
	}
	var out []string
	next := fmt.Sprintf("%s/v2/namespaces/%s/repositories?page_size=100", dockerHubAPI, url.PathEscape(namespace))
	for i := 0; next != "" && i < 1000; i++ {
		var page struct {
			Next    string `json:"next"`
			Results []struct {
				Name string `json:"name"`
			} `json:"results"`
		}
		if _, err := pageJSON(ctx, discoveryHTTP, http.MethodGet, next, nil, func(r *http.Request) {
			if bearer != "" {
				r.Header.Set("Authorization", "Bearer "+bearer)
			}
		}, &page); err != nil {
			return nil, err
		}
		for _, r := range page.Results {
			out = append(out, namespace+"/"+r.Name)
		}
		next = page.Next
	}
	return out, nil
}

// ghcrRepos lists an organisation's (or user's) container packages. The
// token needs read:packages.
func ghcrRepos(ctx context.Context, in Integration, owner string) ([]string, error) {
	if owner == "" {
		return nil, fmt.Errorf("GHCR needs an owner: --set namespace=ORG or an endpoint like ghcr.io/ORG")
	}
	c, err := registryAuth(in)
	if err != nil {
		return nil, err
	}
	token := c.Password
	if token == "" {
		token = c.RegistryToken
	}
	auth := func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	var out []string
	for _, kind := range []string{"orgs", "users"} {
		out = out[:0]
		var lastErr error
		for page := 1; page < 1000; page++ {
			var pk []struct {
				Name string `json:"name"`
			}
			_, err := pageJSON(ctx, discoveryHTTP, http.MethodGet, fmt.Sprintf("%s/%s/%s/packages?package_type=container&per_page=100&page=%d", githubAPI, kind, url.PathEscape(owner), page), nil, auth, &pk)
			if err != nil {
				lastErr = err
				break
			}
			for _, p := range pk {
				out = append(out, strings.ToLower(owner+"/"+p.Name))
			}
			if len(pk) < 100 {
				break
			}
		}
		if lastErr == nil {
			return out, nil
		}
		if kind == "users" || !strings.Contains(lastErr.Error(), "404") {
			return nil, lastErr
		}
	}
	return out, nil
}

// ecrRepos lists repositories with ECR's DescribeRepositories, which the
// scanner role needs (ecr:DescribeRepositories) beside pull access.
func ecrRepos(ctx context.Context, in Integration, host string) ([]string, error) {
	m := ecrHost.FindStringSubmatch(host)
	if m == nil {
		return nil, fmt.Errorf("%s is not an ECR registry", host)
	}
	region := m[3]
	if in.Setting("region") == "" {
		in.Settings = withSetting(in.Settings, "region", region)
	}
	cred, err := awsCredentials(ctx, in)
	if err != nil {
		return nil, err
	}
	var out []string
	next := ""
	for i := 0; i < 1000; i++ {
		req := map[string]any{"maxResults": 1000, "registryId": m[1]}
		if next != "" {
			req["nextToken"] = next
		}
		body, _ := json.Marshal(req)
		var resp struct {
			Repositories []struct {
				RepositoryName string `json:"repositoryName"`
			} `json:"repositories"`
			NextToken string `json:"nextToken"`
		}
		if _, err := pageJSON(ctx, cloudHTTP, http.MethodPost, ecrAPIEndpoint(region), body, func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-amz-json-1.1")
			r.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.DescribeRepositories")
			signAWS(r, body, cred, region, "ecr", now())
		}, &resp); err != nil {
			return nil, fmt.Errorf("ecr:DescribeRepositories: %w", err)
		}
		for _, r := range resp.Repositories {
			out = append(out, r.RepositoryName)
		}
		if next = resp.NextToken; next == "" {
			break
		}
	}
	return out, nil
}

// garRepos lists the images of an Artifact Registry repository
// (LOCATION-docker.pkg.dev/PROJECT/REPOSITORY), with roles/artifactregistry.reader.
func garRepos(ctx context.Context, in Integration, host, prefix string) ([]string, error) {
	parts := strings.SplitN(prefix, "/", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("an Artifact Registry endpoint names its project and repository: %s/PROJECT/REPOSITORY", host)
	}
	project, repo := parts[0], parts[1]
	location := strings.TrimSuffix(host, "-docker.pkg.dev")
	tok, _, err := googleToken(ctx, in)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	next := ""
	for i := 0; i < 1000; i++ {
		u := fmt.Sprintf("%s/v1/projects/%s/locations/%s/repositories/%s/dockerImages?pageSize=1000", garAPI, url.PathEscape(project), url.PathEscape(location), url.PathEscape(repo))
		if next != "" {
			u += "&pageToken=" + url.QueryEscape(next)
		}
		var resp struct {
			DockerImages []struct {
				URI string `json:"uri"`
			} `json:"dockerImages"`
			NextPageToken string `json:"nextPageToken"`
		}
		if _, err := pageJSON(ctx, cloudHTTP, http.MethodGet, u, nil, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+tok)
		}, &resp); err != nil {
			return nil, err
		}
		for _, img := range resp.DockerImages {
			p := strings.TrimPrefix(img.URI, host+"/")
			p, _, _ = strings.Cut(p, "@")
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		if next = resp.NextPageToken; next == "" {
			break
		}
	}
	return out, nil
}

func withSetting(m map[string]string, k, v string) map[string]string {
	out := map[string]string{}
	for a, b := range m {
		out[a] = b
	}
	out[k] = v
	return out
}

// filterRepos keeps repositories under the endpoint's prefix that match a
// pattern. Patterns are globs per path segment ("team/*"); "**" matches
// any number of segments. No patterns keeps everything.
func filterRepos(repos []string, prefix string, patterns []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range repos {
		if prefix != "" && r != prefix && !strings.HasPrefix(r, prefix+"/") {
			continue
		}
		if len(patterns) > 0 && !matchesAny(r, patterns) {
			continue
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

func matchesAny(repo string, patterns []string) bool {
	for _, p := range patterns {
		if globMatch(p, repo) {
			return true
		}
	}
	return false
}

func globMatch(pattern, s string) bool {
	if strings.Contains(pattern, "**") {
		pre, post, _ := strings.Cut(pattern, "**")
		if !strings.HasPrefix(s, pre) {
			return false
		}
		rest := strings.TrimPrefix(s, pre)
		post = strings.TrimPrefix(post, "/")
		if post == "" {
			return true
		}
		segs := strings.Split(rest, "/")
		for i := range segs {
			if globMatch(post, strings.Join(segs[i:], "/")) {
				return true
			}
		}
		return false
	}
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}

// literal keeps the patterns that name one repository.
func literal(patterns []string) []string {
	var out []string
	for _, p := range patterns {
		if !strings.ContainsAny(p, "*?[") {
			out = append(out, p)
		}
	}
	return out
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if p = strings.Trim(p, "/"); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// newestTags keeps tags matching re, newest first by version order, at
// most max. Registries do not order tags or date them in the tag list, so
// "newest" is version order: 1.10 after 1.9, release after its rc.
func newestTags(tags []string, re *regexp.Regexp, max int) []string {
	var keep []string
	for _, t := range tags {
		if re.MatchString(t) && !strings.HasPrefix(t, "sha256-") { // cosign signature and attestation tags
			keep = append(keep, t)
		}
	}
	sort.SliceStable(keep, func(i, j int) bool { return versionLess(keep[j], keep[i]) })
	if len(keep) > max {
		keep = keep[:max]
	}
	return keep
}

// versionLess orders tags by their numeric and text runs; "latest" sorts
// above everything, since it is what a deployment that names no version
// gets.
func versionLess(a, b string) bool {
	if a == b {
		return false
	}
	if b == "latest" {
		return true
	}
	if a == "latest" {
		return false
	}
	ra, rb := runs(a), runs(b)
	for i := 0; i < len(ra) && i < len(rb); i++ {
		x, y := ra[i], rb[i]
		xn, xerr := strconv.Atoi(x)
		yn, yerr := strconv.Atoi(y)
		switch {
		case xerr == nil && yerr == nil:
			if xn != yn {
				return xn < yn
			}
		case xerr == nil:
			return false // a number beats text: 1.0 after 1.0-rc1
		case yerr == nil:
			return true
		default:
			if x != y {
				return x < y
			}
		}
	}
	return len(ra) > len(rb) // 1.0 after 1.0-rc1: fewer runs is the release
}

func runs(s string) []string {
	var out []string
	cur := ""
	digit := false
	for _, r := range s {
		d := unicode.IsDigit(r)
		if !unicode.IsLetter(r) && !d {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		if cur != "" && d != digit {
			out = append(out, cur)
			cur = ""
		}
		cur += string(r)
		digit = d
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// remoteOptions authenticates registry requests and trusts the
// integration's CA file, if it has one.
func remoteOptions(ctx context.Context, in Integration, kc authn.Keychain) ([]remote.Option, error) {
	opts := []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(kc)}
	if in.Setting("ca_file") != "" {
		client, err := providerClient(in)
		if err != nil {
			return nil, err
		}
		opts = append(opts, remote.WithTransport(client.Transport))
	}
	return opts, nil
}

// providerClient is an HTTP client for the registry's own API, trusting
// the system roots plus the integration's CA file.
func providerClient(in Integration) (*http.Client, error) {
	caFile := in.Setting("ca_file")
	if caFile == "" {
		return discoveryHTTP, nil
	}
	pem, err := fileguard.Read(caFile, 4<<20, false)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s contains no usable certificate", caFile)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, nil
}

// HTTPClient is an HTTP client for a connection's own API, trusting the
// system roots plus the connection's CA file when it names one.
func HTTPClient(in Integration) (*http.Client, error) { return providerClient(in) }
