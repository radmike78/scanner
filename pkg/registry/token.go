package registry

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// TokenService must match both the connection policy and its private
// credential. Never take a realm, service, audience or scope from a response.
type TokenService struct {
	URL     string `json:"url"`
	Service string `json:"service"`
}

var (
	tokenEndpoint = regexp.MustCompile(`^https://[a-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+$`)
	tokenAudience = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,252}$`)
	tokenValue    = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
)

func (s TokenService) valid() bool {
	if len(s.URL) > 512 || !tokenEndpoint.MatchString(s.URL) || !tokenAudience.MatchString(s.Service) {
		return false
	}
	u, err := url.Parse(s.URL)
	if err != nil || strings.HasPrefix(u.Hostname(), ".") || strings.Contains(u.Hostname(), "..") || strings.HasSuffix(u.Hostname(), ".") {
		return false
	}
	_, err = credentialScope("https://" + u.Host)
	return err == nil
}

// Each receiver handles one discovery or authorized transfer serially.
// Only the most recent repository token can be reused within that operation.
type scopedToken struct {
	repository string
	value      string
	until      time.Time
}

func (r *receiver) pullScope(path string) string {
	resource, _, _ := strings.Cut(path, "?")
	key, ok := strings.CutPrefix(resource, "/v2/")
	last := strings.LastIndexByte(key, '/')
	if !ok || last <= 0 {
		return ""
	}
	parent, object := key[:last], key[last+1:]
	sep := strings.LastIndexByte(parent, '/')
	if sep <= 0 {
		return ""
	}
	repository, kind := parent[:sep], parent[sep+1:]
	if !slices.Contains(r.policy.Repositories, repository) {
		return ""
	}
	switch kind {
	case "tags":
		if object == "list" {
			return repository
		}
	case "manifests":
		if tagID.MatchString(object) || shaID.MatchString(object) {
			return repository
		}
	case "blobs":
		if shaID.MatchString(object) {
			return repository
		}
	}
	return ""
}

func (r *receiver) exchange(ctx context.Context, path string) (string, string) {
	repository := r.pullScope(path)
	if repository == "" {
		return "", "forbidden"
	}
	if r.exchanged.repository == repository && time.Now().Before(r.exchanged.until) {
		return r.exchanged.value, ""
	}
	r.exchanged = scopedToken{}
	if !r.reserve(ctx) {
		return "", incomplete
	}
	issuer := r.auth.TokenService
	query := url.Values{"service": {issuer.Service}, "scope": {"repository:" + repository + ":pull"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer.URL+"?"+query.Encode(), nil)
	if err != nil {
		return "", incomplete
	}
	req.SetBasicAuth(r.auth.Username, r.auth.Password)
	req.Header.Set("Accept", "application/json")
	now := time.Now()
	resp, err := r.client.Do(req)
	if err != nil {
		return "", "unavailable"
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusForbidden:
		return "", "forbidden"
	case http.StatusUnauthorized:
		return "", "authentication_failed"
	case http.StatusOK:
	default:
		return "", incomplete
	}
	const limit = 32 << 10
	if resp.ContentLength > limit || resp.Header.Get("Content-Encoding") != "" {
		return "", incomplete
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(raw)
	if err != nil || len(raw) > limit {
		return "", incomplete
	}
	var reply struct {
		Token   string `json:"token"`
		Access  string `json:"access_token"`
		Expires int64  `json:"expires_in"`
		Issued  string `json:"issued_at"`
	}
	// Distribution specifies a 60-second default. Never retain a bearer
	// longer than the operation, even if the server grants a longer TTL.
	reply.Expires = 60
	if json.Unmarshal(raw, &reply) != nil || reply.Expires <= 0 || reply.Expires > 86400 ||
		reply.Access != "" && reply.Token != "" && reply.Access != reply.Token {
		return "", "authentication_failed"
	}
	if reply.Token == "" {
		reply.Token = reply.Access
	}
	if len(reply.Token) > 16384 || !tokenValue.MatchString(reply.Token) {
		return "", "authentication_failed"
	}
	start := now
	if reply.Issued != "" {
		date, err := time.Parse(time.RFC3339, reply.Issued)
		if err != nil || date.After(now.Add(30*time.Second)) {
			return "", "authentication_failed"
		}
		start = minTime(start, date)
	}
	until := start.Add(time.Duration(reply.Expires) * time.Second)
	if !time.Now().Before(until) {
		return "", "authentication_failed"
	}
	r.exchanged = scopedToken{repository, reply.Token, until}
	return reply.Token, ""
}
