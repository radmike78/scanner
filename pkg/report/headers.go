package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// HeaderReview projects one supplied response. The caller must authorize
// the import. No status or field here authenticates a service or a capture.
type HeaderReview struct {
	Application string            `json:"application"`
	Transport   string            `json:"transport"`
	Status      int               `json:"status"`
	Audience    string            `json:"audience"`
	Complete    bool              `json:"complete"`
	Captured    *time.Time        `json:"captured_at,omitempty"`
	Sensitive   *bool             `json:"sensitive,omitempty"`
	SHA256      string            `json:"sha256"`
	Headers     int               `json:"headers"`
	Findings    []ManifestFinding `json:"findings"`
}

type headerEvidence struct {
	Schema      string     `json:"schema"`
	Application string     `json:"application"`
	Transport   string     `json:"transport"`
	Status      int        `json:"status"`
	Audience    string     `json:"audience"`
	Complete    *bool      `json:"complete"`
	Captured    *time.Time `json:"captured_at"`
	Sensitive   *bool      `json:"sensitive"`
	Headers     []struct {
		Name  string  `json:"name"`
		Value *string `json:"value"`
	} `json:"headers"`
}

var badHeaders = errors.New("expected a sanitized krino.headers/v1 response with supported fields")

// ReviewHeaders accepts a bounded projection, never a HAR, URL or raw HTTP.
// Reject parser errors without including a field name or value in diagnostics.
func ReviewHeaders(raw []byte) (*HeaderReview, error) {
	var e headerEvidence
	if len(raw) > 128<<10 || json.Unmarshal(raw, &e, json.RejectUnknownMembers(true)) != nil ||
		e.Schema != "krino.headers/v1" || !workloadLabel.MatchString(e.Application) ||
		(e.Transport != "http" && e.Transport != "https") || (e.Audience != "browser" && e.Audience != "api") ||
		e.Complete == nil || e.Status < 200 || e.Status > 599 || e.Headers == nil || len(e.Headers) > 128 ||
		(e.Captured != nil && e.Captured.IsZero()) {
		return nil, badHeaders
	}
	fields := map[string][]string{}
	for _, h := range e.Headers {
		if h.Value == nil || len(*h.Value) > 8192 || strings.IndexFunc(*h.Value, func(c rune) bool { return c < 32 || c > 126 }) >= 0 ||
			strings.IndexFunc(h.Name, func(c rune) bool { return c < 33 || c > 126 }) >= 0 {
			return nil, badHeaders
		}
		k := strings.ToLower(h.Name)
		switch k {
		case "set-cookie", "cache-control", "vary", "content-security-policy", "content-security-policy-report-only":
		case "content-type", "x-content-type-options", "strict-transport-security", "x-frame-options", "referrer-policy", "access-control-allow-origin", "access-control-allow-credentials":
			if len(fields[k]) > 0 {
				return nil, badHeaders
			}
		default:
			return nil, badHeaders
		}
		v := strings.TrimSpace(*h.Value)
		if v == "" || (k == "vary" || k == "referrer-policy") && strings.Contains(v, `"`) {
			return nil, badHeaders
		}
		if k == "cache-control" || k == "strict-transport-security" {
			separator := byte(',')
			if k == "strict-transport-security" {
				separator = ';'
			}
			if !safeDirectives(v, separator) {
				return nil, badHeaders
			}
		}
		fields[k] = append(fields[k], v)
	}
	r := &HeaderReview{
		Application: e.Application, Transport: e.Transport, Status: e.Status,
		Audience: e.Audience, Complete: *e.Complete, Captured: e.Captured, Sensitive: e.Sensitive,
		SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Headers: len(e.Headers), Findings: []ManifestFinding{},
	}
	if !r.cookies(fields["set-cookie"]) || !r.origins(fields) {
		return nil, badHeaders
	}
	r.transport(fields)
	body := e.Status != 204 && e.Status != 205 && e.Status != 304
	content := firstField(fields, "content-type")
	if body && r.Complete && content == "" {
		r.issue("media", "review", "No media type declared", "Clients may interpret the content differently.", "Declare the correct Content-Type on each response.", "Check success and error responses separately.", "CWE-430")
	}
	if content != "" {
		typ, _, err := mime.ParseMediaType(content)
		if err != nil || !strings.Contains(typ, "/") {
			return nil, badHeaders
		}
		if body && (typ == "text/html" || typ == "application/xhtml+xml") {
			r.document(fields)
		}
	}
	nosniff := firstField(fields, "x-content-type-options")
	if body && (r.Complete || nosniff != "") && !strings.EqualFold(nosniff, "nosniff") {
		r.issue("nosniff", "review", "Content sniffing guard missing or invalid", "Browsers may interpret some resources as a different type.", "Send X-Content-Type-Options with nosniff and an accurate media type.", "Retest scripts and styles with their declared media types.", "CWE-430")
	}
	if body && r.Sensitive != nil && *r.Sensitive {
		cache := directives(fields["cache-control"])
		if slices.Contains(cache, "public") || r.Complete && !slices.Contains(cache, "no-store") {
			r.issue("cache", "high", "Private content needs a storage policy", "The stated sensitivity and caching directives warrant review. A client or intermediary might retain data.", "Use Cache-Control no-store for sensitive responses and remove public caching.", "Check gateway and client cache behavior with disposable user data.", "CWE-525")
		}
	}
	if !r.Complete {
		r.issue("coverage", "review", "Only some response fields were supplied", "Missing headers cannot be evaluated from this export.", "Export all supported fields from the same response, retaining redactions.", "Compare the capture with the served response before declaring completeness.", "Evidence scope")
	}
	slices.SortStableFunc(r.Findings, func(a, b ManifestFinding) int { return strings.Compare(a.Priority, b.Priority) })
	return r, nil
}

func (r *HeaderReview) issue(id, priority, title, why, action, verify, ref string) {
	r.Findings = append(r.Findings, ManifestFinding{ID: id, Scope: "Response", Category: "Application", Priority: priority, Title: title, Why: why, Action: action, Verify: verify, Reference: ref + " · OWASP Secure Headers Project"})
}

func firstField(fields map[string][]string, k string) string {
	if v := fields[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// Quoted extensions may contain text resembling another directive.
// Restrict this projection to simple quoted values without list separators.
func safeDirectives(s string, separator byte) bool {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			quoted = !quoted
		case '\\':
			return false
		case separator:
			if quoted {
				return false
			}
		}
	}
	return !quoted
}

func directives(lines []string) []string {
	var out []string
	for _, v := range lines {
		for item := range strings.SplitSeq(strings.ToLower(v), ",") {
			out = append(out, strings.TrimSpace(item))
		}
	}
	return out
}

func (r *HeaderReview) transport(fields map[string][]string) {
	if r.Transport == "http" {
		r.issue("cleartext", "high", "Response captured over plain HTTP", "Anyone able to observe the connection could read or alter data sent on it. A redirect cannot protect an earlier request.", "Serve HTTPS end to end and keep sensitive data off unencrypted paths.", "Verify the client connection, certificate and every proxy hop separately.", "CWE-319")
		return
	}
	if r.Audience != "browser" {
		return
	}
	h := firstField(fields, "strict-transport-security")
	if h == "" && !r.Complete {
		return
	}
	var found bool
	var age uint64
	for item := range strings.SplitSeq(h, ";") {
		k, v, eq := strings.Cut(strings.TrimSpace(item), "=")
		if !strings.EqualFold(strings.TrimSpace(k), "max-age") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) > 1 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if found || !eq || err != nil {
			age = 0
			break
		}
		age, found = n, true
	}
	if age == 0 {
		r.issue("hsts", "review", "No positive HTTPS policy lifetime confirmed", "A browser may allow a later unencrypted connection. Preload and existing browser state are unknown.", "After testing HTTPS and renewal, set a positive Strict-Transport-Security max-age on the secure endpoint.", "Verify policy persistence in a disposable browser before increasing the lifetime.", "CWE-319")
	}
}

// Restrict cookie evidence to a redacted attribute projection. Do not accept
// values, names, paths, domains, expiry dates or combined cookie fields.
func (r *HeaderReview) cookies(lines []string) bool {
	var plain, script, cross bool
	for _, line := range lines {
		parts := strings.Split(line, ";")
		if parts[0] != "redacted=redacted" {
			return false
		}
		seen := map[string]bool{}
		same := ""
		for _, part := range parts[1:] {
			k, v, eq := strings.Cut(strings.ToLower(strings.TrimSpace(part)), "=")
			if seen[k] {
				return false
			}
			seen[k] = true
			switch k {
			case "secure", "httponly", "partitioned":
				if eq {
					return false
				}
			case "samesite":
				if !slices.Contains([]string{"lax", "strict", "none"}, v) {
					return false
				}
				same = v
			default:
				return false
			}
		}
		plain = plain || !seen["secure"]
		script = script || !seen["httponly"]
		cross = cross || same == "" || same == "none"
	}
	if plain {
		r.issue("cookie-secure", "high", "A cookie lacks Secure", "If accepted, the cookie may be sent over an unencrypted connection.", "Require Secure on sensitive cookies and use HTTPS.", "Check browser acceptance and the effective cookie policy.", "CWE-614")
	}
	if script {
		r.issue("cookie-script", "review", "A cookie lacks HttpOnly", "If the cookie contains a session identifier, browser scripts may be able to read it.", "Set HttpOnly on sessions. Keep script-readable state separate.", "Check sign-in and verify session cookies are hidden from page scripts.", "CWE-1004")
	}
	if cross {
		r.issue("cookie-site", "review", "Review cross-site cookie use", "A cookie has SameSite=None or no explicit same-site rule. Browser defaults and session use are unknown.", "Choose Lax or Strict where possible. Require Secure and separate request protections for cross-site sessions.", "Exercise normal sign-in, identity redirects and request authorization.", "CWE-1275")
	}
	return true
}

func (r *HeaderReview) origins(fields map[string][]string) bool {
	origin := firstField(fields, "access-control-allow-origin")
	credentials := firstField(fields, "access-control-allow-credentials")
	if credentials != "" && credentials != "true" {
		return false
	}
	switch origin {
	case "":
	case "*":
		r.issue("cors-any", "review", "Any origin may read uncredentialed responses", "Public data may permit this. Browsers block credentialed reads with a wildcard even when credentials are allowed.", "For private data, allow only reviewed origins and enforce application authorization separately.", "Check the policy for both public and authenticated routes.", "CWE-942")
	case "null":
		r.issue("cors-null", "high", "Opaque origins are allowed", "Unrelated browser contexts can share the null origin. This can expose permitted responses to unintended callers.", "Remove null from the origin policy and allow only explicit approved origins.", "Check embedded and isolated browser contexts with test data.", "CWE-942")
	default:
		u, err := url.Parse(origin)
		if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || origin != u.Scheme+"://"+u.Host || strings.ContainsAny(u.Host, "*,") || strings.HasSuffix(u.Host, ":") {
			return false
		}
		if port := u.Port(); port != "" {
			if _, err := strconv.ParseUint(port, 10, 16); err != nil {
				return false
			}
		}
		if u.Scheme == "http" && credentials == "true" {
			r.issue("cors-http", "high", "An HTTP origin is trusted with credentials", "Unencrypted content at the approved origin may be modified in transit and gain access to permitted data.", "Remove insecure origins and grant credentialed access only to required HTTPS origins.", "Retest browser access for each permitted client.", "CWE-942")
		}
		vary := directives(fields["vary"])
		if r.Complete && !slices.Contains(vary, "origin") && !slices.Contains(vary, "*") {
			r.issue("vary", "review", "Origin handling needs a cache review", "If the allowed origin changes by request, shared caches could serve the wrong policy. A fixed policy may be intentional.", "When origin selection varies, include Origin in Vary.", "Compare cache headers across approved client origins.", "CWE-942")
		}
	}
	return true
}

func (r *HeaderReview) document(fields map[string][]string) {
	policies := fields["content-security-policy"]
	frame, policyFrame := false, false
	if r.Complete && len(policies) == 0 {
		why := "No enforcing policy header was supplied. Browser protections from other sources are unknown."
		if len(fields["content-security-policy-report-only"]) > 0 {
			why = "The report-only policy records violations without blocking them."
		}
		r.issue("csp", "review", "No enforcing content policy header", why, "Test a restrictive Content-Security-Policy before enforcement.", "Review violations and retest scripts, styles and embedded content.", "CWE-693")
	}
	// The first occurrence of a directive wins within a policy. Enforced
	// policies combine restrictively and take precedence over X-Frame-Options.
	for _, line := range policies {
		for policy := range strings.SplitSeq(strings.ToLower(line), ",") {
			for part := range strings.SplitSeq(policy, ";") {
				tokens := strings.Fields(part)
				if len(tokens) == 0 || tokens[0] != "frame-ancestors" {
					continue
				}
				policyFrame = true
				if len(tokens) == 2 && (tokens[1] == "'none'" || tokens[1] == "'self'") {
					frame = true
				}
				break
			}
		}
	}
	xfo := firstField(fields, "x-frame-options")
	if r.Complete && !frame && (policyFrame || !strings.EqualFold(xfo, "DENY") && !strings.EqualFold(xfo, "SAMEORIGIN")) {
		r.issue("framing", "review", "Cross-site framing needs review", "If embedding is allowed, another site could mislead users about the action they are taking. An explicit partner may be intentional.", "Set frame-ancestors in the enforcing policy to approved origins or deny framing.", "Test expected embedding and blocked third-party framing in staging.", "CWE-1021")
	}
	ref := directives(fields["referrer-policy"])
	if len(ref) > 0 && ref[len(ref)-1] == "unsafe-url" {
		r.issue("referrer", "review", "Full referring addresses may be sent", "Links can disclose private path or query data to other sites.", "Use strict-origin-when-cross-origin or no-referrer and keep secrets out of URLs.", "Check outbound navigation using dummy values.", "CWE-200")
	}
}
