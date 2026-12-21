package console

import (
	"crypto/x509"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var uriPattern = regexp.MustCompile(`^(spiffe|https)://[a-z0-9][a-z0-9.-]*/[a-zA-Z0-9._/-]+$`)

// The URI is an opaque, case-sensitive identifier from the enterprise CA.
// No part of the URI is fetched, resolved or interpreted as a role.
func validURI(s string) bool {
	if len(s) > 256 || !uriPattern.MatchString(s) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || strings.Contains(u.Hostname(), "..") {
		return false
	}
	for _, part := range strings.Split(u.Path[1:], "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (s *service) enroll(ws *workspace, m member, required bool) error {
	if m.Policy != "" {
		if s.revocations == nil || len(m.Policy) > 128 || m.Policy == "2.5.29.32.0" {
			return errConfig
		}
		oid, err := x509.ParseOID(m.Policy)
		if err != nil || oid.String() != m.Policy {
			return errConfig
		}
	}
	if required && m.URI == "" {
		return errConfig
	}
	if m.URI != "" {
		if !validURI(m.URI) || s.identities[m.URI] {
			return errConfig
		}
		s.identities[m.URI] = true
	}
	if (m.Next == "") != (m.Retire == "") {
		return errConfig
	}
	if m.Next != "" {
		if _, err := time.Parse(time.RFC3339, m.Retire); err != nil {
			return errConfig
		}
	}
	limit := new(allowance)
	for _, key := range []string{m.Key, m.Next} {
		if key == "" {
			continue
		}
		if !keyPattern.MatchString(key) || s.users[key].ws != nil {
			return errConfig
		}
		s.users[key] = principal{m, ws, limit}
	}
	return nil
}

func (s *service) identify(leaf *x509.Certificate, at time.Time) (principal, bool) {
	key := hashHex(leaf.RawSubjectPublicKeyInfo)
	p, ok := s.users[key]
	if !ok || p.Role == "inactive" || s.revoked[hashHex(leaf.Raw)] || p.Role == "delegate" && !p.Delegation.active(at) {
		return principal{}, false
	}
	if p.Policy != "" {
		if s.revocations == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) ||
			!slices.ContainsFunc(leaf.Policies, func(oid x509.OID) bool { return oid.String() == p.Policy }) {
			return principal{}, false
		}
	}
	if p.URI != "" && (len(leaf.URIs) != 1 || leaf.URIs[0].String() != p.URI) {
		return principal{}, false
	}
	if p.Retire != "" && key == p.Key {
		until, err := time.Parse(time.RFC3339, p.Retire)
		if err != nil || !at.Before(until) {
			return principal{}, false
		}
	}
	// Record the actual key used during overlap, not the old configured key.
	p.Key = key
	return p, true
}
