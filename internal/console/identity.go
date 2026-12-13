package console

import (
	"crypto/x509"
	"net/url"
	"regexp"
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
	for _, key := range []string{m.Key, m.Next} {
		if key == "" {
			continue
		}
		if !keyPattern.MatchString(key) || s.users[key].ws != nil {
			return errConfig
		}
		s.users[key] = principal{m, ws}
	}
	return nil
}

func (s *service) identify(leaf *x509.Certificate, at time.Time) (principal, bool) {
	key := hashHex(leaf.RawSubjectPublicKeyInfo)
	p, ok := s.users[key]
	if !ok || s.revoked[hashHex(leaf.Raw)] {
		return principal{}, false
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
