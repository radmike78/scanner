package console

import (
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Access administrators can select only previously enrolled identities with
// a fixed certificate, tenant, broker subject and directory restriction.
type accessPolicy struct {
	Requester string   `json:"requester"`
	Reviewer  string   `json:"reviewer"`
	Accounts  []string `json:"accounts"`
	Approved  string   `json:"approved_sha256,omitempty"`
}

type accessChange struct {
	Account string `json:"account"`
	Role    string `json:"role"`
	Action  string `json:"action"`
	Head    string `json:"head"`
}

type accessEvent struct {
	accessChange
	Actor string    `json:"actor"`
	At    time.Time `json:"at"`
}

type accessLog struct {
	Schema  string        `json:"schema"`
	Binding string        `json:"binding"`
	Tenant  string        `json:"tenant"`
	Events  []accessEvent `json:"events"`
}

type accessReview struct {
	mu     sync.Mutex
	policy accessPolicy
	log    accessLog
	store  workspace
	head   string
	staged bool
	roles  map[string]string
}

func managedRole(role string) bool {
	return role == "viewer" || role == "analyst" || role == "inactive"
}

func (s *service) openAccess(t *tenant, state string) (*accessReview, error) {
	if !idPattern.MatchString(t.ID) {
		return nil, errConfig
	}
	path := filepath.Join(state, "access-"+t.ID+".json")
	if t.Access == nil {
		// Dropping a policy must not silently restore baseline roles.
		if state != "" {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return nil, errConfig
			}
		}
		return nil, nil
	}
	p := *t.Access
	if state == "" || s.verifier == nil || s.verifier.directory == nil || s.verifier.directory.restrictions == nil ||
		p.Requester == p.Reviewer || len(p.Accounts) < 1 || len(p.Accounts) > 126 {
		return nil, errConfig
	}
	members := map[string]member{}
	for _, m := range t.Members {
		members[m.ID] = m
	}
	for _, id := range []string{p.Requester, p.Reviewer} {
		m := members[id]
		if m.Role != "viewer" || m.Subject == "" {
			return nil, errConfig
		}
	}
	a := &accessReview{policy: p, roles: map[string]string{}}
	for _, id := range p.Accounts {
		m := members[id]
		if id == p.Requester || id == p.Reviewer || m.Subject == "" || !managedRole(m.Role) || a.roles[id] != "" {
			return nil, errConfig
		}
		a.roles[id] = m.Role
	}
	// The activation pin is external to the immutable enrollment binding.
	binding := p
	binding.Approved = ""
	d := s.verifier.directory
	raw, err := json.Marshal(struct {
		Policy        accessPolicy
		Members       []member
		Issuer, Realm string
		Groups        map[string]string
	}{binding, t.Members, s.verifier.config.Issuer, d.Realm, d.Required}, json.Deterministic(true))
	if err != nil {
		return nil, errConfig
	}
	a.log = accessLog{Schema: "krino.access-review/v1", Tenant: t.ID, Binding: hashHex(raw)}
	a.store.path = path
	empty, err := json.Marshal(a.log)
	if err != nil {
		return nil, errConfig
	}
	a.head = hashHex(empty)
	data, err := privateFile(a.store.path, 256<<10)
	if errors.Is(err, os.ErrNotExist) && p.Approved == "" {
		return a, nil
	}
	var saved accessLog
	if err != nil || json.Unmarshal(data, &saved, json.RejectUnknownMembers(true)) != nil ||
		saved.Schema != a.log.Schema || saved.Tenant != t.ID || saved.Binding != a.log.Binding || len(saved.Events) == 0 || len(saved.Events) > 256 {
		return nil, errStore
	}
	matched := p.Approved == ""
	for _, e := range saved.Events {
		if e.At.After(time.Now()) || !a.accepts(e) {
			return nil, errStore
		}
		a.log.Events = append(a.log.Events, e)
		raw, err := json.Marshal(a.log)
		if err != nil {
			return nil, errStore
		}
		a.head = hashHex(raw)
		if e.Action == "approve" {
			if matched {
				// A single approval may await a protected pin and restart.
				a.staged = true
			} else {
				a.roles[e.Account] = e.Role
				matched = a.head == p.Approved
			}
		}
	}
	if !matched || hashHex(data) != a.head {
		return nil, errStore
	}
	t.Members = slices.Clone(t.Members)
	for i, m := range t.Members {
		if role := a.roles[m.ID]; role != "" {
			t.Members[i].Role = role
		}
	}
	return a, nil
}

func (a *accessReview) administrator(id string) bool {
	return a != nil && (id == a.policy.Requester || id == a.policy.Reviewer)
}

func (a *accessReview) pending() *accessEvent {
	if n := len(a.log.Events); n != 0 && a.log.Events[n-1].Action == "request" {
		return &a.log.Events[n-1]
	}
	return nil
}

func (a *accessReview) accepts(e accessEvent) bool {
	n := len(a.log.Events)
	if a.staged || a.head != e.Head || a.roles[e.Account] == "" || !managedRole(e.Role) || a.roles[e.Account] == e.Role ||
		e.At.IsZero() || n >= 256 || n > 0 && e.At.Before(a.log.Events[n-1].At) {
		return false
	}
	pending := a.pending()
	if pending == nil {
		return e.Action == "request" && e.Actor == a.policy.Requester
	}
	return e.Actor == a.policy.Reviewer && e.Account == pending.Account && e.Role == pending.Role &&
		(e.Action == "decline" || e.Action == "approve" && e.At.Sub(pending.At) < 24*time.Hour)
}

func (a *accessReview) commit(actor string, change accessChange, authorized func() bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store.blocked {
		return errStore
	}
	e := accessEvent{accessChange: change, Actor: actor, At: time.Now().UTC()}
	if !a.accepts(e) {
		return errTransition
	}
	next := a.log
	next.Events = append(next.Events, e)
	data, err := json.Marshal(next)
	if err != nil || len(data) > 256<<10 {
		return errStore
	}
	if err = a.store.saveFile(data, authorized); err != nil {
		return err
	}
	a.log, a.head, a.staged = next, hashHex(data), e.Action == "approve"
	return nil
}
