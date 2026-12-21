package console

import (
	"net/http"
	"sync"
	"time"
)

// Allocation is tied to enrollment, never to an IP, header or token. Old and
// replacement certificates share the same allowance during key rotation.
type allowance struct {
	mu                  sync.Mutex
	last                time.Time
	requests, mutations time.Duration
	active              int
}

const (
	readCost  = time.Second / 5
	writeCost = time.Second
	burst     = 12 * time.Second
)

func (a *allowance) acquire(now time.Time, write bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last.IsZero() {
		a.last, a.requests, a.mutations = now, burst, burst
	}
	if elapsed := now.Sub(a.last); elapsed > 0 {
		a.last = now
		a.requests += min(elapsed, burst-a.requests)
		a.mutations += min(elapsed, burst-a.mutations)
	}
	if a.active >= 2 || a.requests < readCost || write && a.mutations < writeCost {
		return false
	}
	a.requests -= readCost
	if write {
		a.mutations -= writeCost
	}
	a.active++
	return true
}
func (a *allowance) release() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active--
}

// Re-evaluate live validity after blocking I/O, even on an existing TLS
// connection. Certificate enrollment and revocations are immutable per server.
func (s *service) certificatePrincipal(r *http.Request, now time.Time) (principal, bool) {
	if r.Context().Err() != nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return principal{}, false
	}
	chain := r.TLS.VerifiedChains[0]
	for _, cert := range chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return principal{}, false
		}
	}
	user, ok := s.identify(chain[0], now)
	if !ok || !s.revocations.allows(chain, now) {
		return principal{}, false
	}
	return user, true
}

func (s *service) authorize(r *http.Request, now time.Time) (principal, bool) {
	user, ok := s.certificatePrincipal(r, now)
	if !ok {
		return principal{}, false
	}
	h := r.Header
	if s.browser != nil && len(r.CookiesNamed(sessionCookie)) > 0 {
		if user.Subject == "" || user.Role == "monitor" {
			return principal{}, false
		}
		session, valid := s.browser.lookup(r, now)
		if !valid {
			return principal{}, false
		}
		h = http.Header{"Authorization": {session.access}}
	}
	if !s.verifier.allows(h, user.Subject, r.TLS.VerifiedChains[0][0].Raw, now) {
		return principal{}, false
	}
	return user, true
}
