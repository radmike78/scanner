package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

// Session is one signed-in browser.
type Session struct {
	Name string
	// Display is the person's name as the provider gave it, when it did.
	Display string
	// Roles are the roles the person holds: one for a Krino account, and
	// one for each mapped group for someone from an identity provider.
	Roles []Role
	// Label describes them in a few words, such as "Administrator".
	Label string
	// Allowed is what they may do. It is worked out again on every
	// request, so a change to a role applies at once.
	Allowed Allowed
	// Source is "account" for a Krino account and "provider" for an
	// identity provider, which Provider then names.
	Source   string
	Provider string
	// Groups and Email are what the provider last said about the person.
	// They decide which groups here the person is in.
	Groups []string
	Email  string
	// MustChange holds the session to changing its password and nothing
	// else.
	MustChange bool
	Started    time.Time
	Seen       time.Time
}

// Can reports whether this session may do something. A session that still
// has to change its password may do nothing else.
func (s Session) Can(p Permission) bool { return !s.MustChange && s.Allowed[p] }

// Sessions holds who is signed in. It is kept in memory: stopping the
// console signs everybody out.
type Sessions struct {
	// Idle ends a session nobody has used for this long, and Longest ends
	// it however busy it has been, so that a change of group at the
	// provider takes effect within a working day.
	Idle, Longest time.Duration
	// Now is the clock, replaced in tests.
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*Session
}

const (
	maxSessions       = 5000
	maxSessionsPerson = 10
)

// NewSessions returns an empty set with Krino's usual limits.
func NewSessions() *Sessions {
	return &Sessions{Idle: time.Hour, Longest: 10 * time.Hour, Now: time.Now, m: map[string]*Session{}}
}

// key is what a session is stored under: a digest of the value the browser
// holds, so the value itself is not kept anywhere.
func key(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// Start signs someone in and returns the value their browser keeps.
func (s *Sessions) Start(sess Session) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	now := s.Now().UTC()
	sess.Started, sess.Seen = now, now
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	// Someone signing in over and over does not push other people out:
	// their own oldest sessions go first.
	var mine []string
	for k, v := range s.m {
		if v.Name == sess.Name && v.Source == sess.Source {
			mine = append(mine, k)
		}
	}
	if len(mine) >= maxSessionsPerson {
		sort.Slice(mine, func(i, j int) bool { return s.m[mine[i]].Started.Before(s.m[mine[j]].Started) })
		for _, k := range mine[:len(mine)-maxSessionsPerson+1] {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxSessions {
		oldest, when := "", now
		for k, v := range s.m {
			if v.Seen.Before(when) {
				oldest, when = k, v.Seen
			}
		}
		delete(s.m, oldest)
	}
	s.m[key(id)] = &sess
	return id, nil
}

func (s *Sessions) sweep(now time.Time) {
	for k, v := range s.m {
		if now.Sub(v.Seen) > s.Idle || now.Sub(v.Started) > s.Longest {
			delete(s.m, k)
		}
	}
}

// Get returns the session a browser's value names, if it is still good,
// and counts this as a use of it.
func (s *Sessions) Get(id string) (Session, bool) {
	if len(id) != 64 {
		return Session{}, false
	}
	now := s.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.m[key(id)]
	if v == nil {
		return Session{}, false
	}
	if now.Sub(v.Seen) > s.Idle || now.Sub(v.Started) > s.Longest {
		delete(s.m, key(id))
		return Session{}, false
	}
	v.Seen = now
	return *v, true
}

// Changed marks a session as having replaced its password.
func (s *Sessions) Changed(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.m[key(id)]; v != nil {
		v.MustChange = false
	}
}

// SetLimits changes how long sessions last, for those already signed in too.
func (s *Sessions) SetLimits(idle, longest time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Idle, s.Longest = idle, longest
}

// Held is a signed-in session and the name it is kept under, which is not
// the value the browser holds and cannot be used as it.
type Held struct {
	Key string
	Session
}

// From lists the sessions of people a provider vouched for.
func (s *Sessions) From(provider string) []Held {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Held
	for k, v := range s.m {
		if v.Source == "provider" && v.Provider == provider {
			out = append(out, Held{Key: k, Session: *v})
		}
	}
	return out
}

// Renew records what a provider now says about someone who is signed in.
func (s *Sessions) Renew(key, display string, groups []string, email string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.m[key]; v != nil {
		v.Display, v.Groups, v.Email = display, groups, email
	}
}

// Drop ends a session by the name it is kept under.
func (s *Sessions) Drop(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
}

// End signs one browser out.
func (s *Sessions) End(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key(id))
}

// EndFor signs a person out everywhere, except in the browser named. It is
// called when their role, password or account changes, so the change takes
// effect at once.
func (s *Sessions) EndFor(name, source, except string) {
	keep := ""
	if except != "" {
		keep = key(except)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if v.Name == name && v.Source == source && k != keep {
			delete(s.m, k)
		}
	}
}

// Limiter slows down guessing. After a few wrong passwords for one name,
// or many from one address, further tries are refused for a while.
type Limiter struct {
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*tries
}

type tries struct {
	n     int
	first time.Time
	until time.Time
}

const (
	limiterWindow = 15 * time.Minute
	limiterKeys   = 20000
)

// NewLimiter returns an empty limiter.
func NewLimiter() *Limiter { return &Limiter{Now: time.Now, m: map[string]*tries{}} }

// Wait says how long a key is still locked out for, or zero.
func (l *Limiter) Wait(k string) time.Duration {
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if t := l.m[k]; t != nil && t.until.After(now) {
		return t.until.Sub(now)
	}
	return 0
}

// Fail counts one wrong try against a key. allowed is how many are let
// through before a lockout, which doubles each time up to fifteen minutes.
func (l *Limiter) Fail(k string, allowed int) {
	now := l.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) >= limiterKeys {
		for key, t := range l.m {
			if now.Sub(t.first) > limiterWindow && !t.until.After(now) {
				delete(l.m, key)
			}
		}
		if len(l.m) >= limiterKeys {
			// Still full of live entries: someone is spraying names.
			// Forget the lot rather than grow without bound.
			l.m = map[string]*tries{}
		}
	}
	t := l.m[k]
	if t == nil || now.Sub(t.first) > limiterWindow && !t.until.After(now) {
		t = &tries{first: now}
		l.m[k] = t
	}
	t.n++
	if t.n >= allowed {
		over := min(t.n-allowed, 4)
		t.until = now.Add(min(time.Minute<<over, limiterWindow))
	}
}

// Clear forgets a key's wrong tries, after a right one.
func (l *Limiter) Clear(k string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, k)
}
