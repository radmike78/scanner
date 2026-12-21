package console

import (
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// The file-backed listener holds lockState for its entire lifetime. Both
// refresh paths take their own restriction lock before this shared lock.
type directoryFloor struct {
	mu      sync.Mutex
	path    string
	record  floorRecord
	dirty   bool
	blocked bool
}

type floorRecord struct {
	Checksum string      `json:"checksum,omitempty"`
	Schema   string      `json:"schema"`
	Binding  string      `json:"binding"`
	Local    floorEntry  `json:"local"`
	Remote   *floorEntry `json:"remote,omitempty"`
}

type floorEntry struct {
	Digest   string                    `json:"sha256"`
	Revision int64                     `json:"revision,omitempty"`
	Issued   int64                     `json:"issued_at,omitempty"`
	Expires  int64                     `json:"expires_at,omitempty"`
	States   map[string]directoryState `json:"subjects"`
}

func (f floorRecord) checksum() string {
	f.Checksum = ""
	raw, err := json.Marshal(f, json.Deterministic(true))
	if err != nil {
		return ""
	}
	return hashHex(raw)
}

func (r *directoryRestrictions) entry() floorEntry {
	e := floorEntry{Digest: r.digest, States: r.states}
	if s := r.sync; s != nil {
		e.Revision, e.Issued, e.Expires = s.sequence, s.issued, s.expires
	}
	return e
}

// Only a configured stream can reuse a signed snapshot. Never let a
// cached projection grant access before the first successful live poll.
func (r *directoryRestrictions) resume(p *directoryPolicy, prior floorEntry) bool {
	if !keyPattern.MatchString(prior.Digest) || len(prior.States) != len(p.Required) {
		return false
	}
	for subject := range p.Required {
		state := prior.States[subject]
		if !(state.State == "active" && state.After > 0 || state.State == "suspended" && state.After == 0) {
			return false
		}
	}
	if s := r.sync; s != nil {
		if prior.Revision < 1 || prior.Issued <= 0 || prior.Expires <= prior.Issued || prior.Expires-prior.Issued > p.Age {
			return false
		}
		if r.path == "" && s.sequence >= prior.Revision {
			// A higher configured minimum supersedes the cached revision.
			r.states = prior.States
			s.issued = prior.Issued
			return true
		}
		s.sequence, s.issued, s.expires = prior.Revision, prior.Issued, prior.Expires
	} else if prior.Revision != 0 || prior.Issued != 0 || prior.Expires != 0 {
		return false
	}
	pin := r.digest
	r.states, r.digest = prior.States, prior.Digest
	return r.path == "" || r.refresh(p) && r.digest == pin
}

func (s *service) loadDirectoryFloor(c config) error {
	if c.State == "" {
		if c.RequireFloor {
			return errConfig
		}
		return nil
	}
	f := &directoryFloor{path: filepath.Join(c.State, "directory-floor.json")}
	raw, err := privateFile(f.path, 2<<20)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && (!missing || c.RequireFloor) {
		return errStore
	}
	if s.verifier == nil || s.verifier.directory == nil || s.verifier.directory.restrictions == nil {
		if !missing || c.RequireFloor {
			return errConfig
		}
		return nil
	}
	p := s.verifier.directory
	r := p.restrictions
	stream := r.sync
	if p.poll != nil {
		stream = p.poll.projection.sync
	}
	binding := struct {
		Issuer, Audience, Client, Realm, Catalog, Key string
		Poll                                          bool
		Groups                                        map[string]string
	}{Issuer: c.Federation.Issuer, Audience: c.Federation.Audience, Client: c.Federation.Client, Realm: p.Realm, Poll: p.poll != nil, Groups: p.Required}
	if stream != nil {
		binding.Catalog, binding.Key = stream.catalog, hashHex(stream.key)
	}
	scope, err := json.Marshal(binding, json.Deterministic(true))
	if err != nil {
		return errConfig
	}
	f.dirty = true
	f.record = floorRecord{Schema: "krino.directory-floor/v1", Binding: hashHex(scope)}
	if !missing {
		var saved floorRecord
		if json.Unmarshal(raw, &saved, json.RejectUnknownMembers(true)) != nil || !keyPattern.MatchString(saved.Checksum) || saved.Checksum != saved.checksum() || saved.Schema != f.record.Schema || saved.Binding != f.record.Binding ||
			!r.resume(p, saved.Local) || saved.Remote != nil && (p.poll == nil || !p.poll.projection.resume(p, *saved.Remote)) {
			return errStore
		}
		f.dirty = r.digest != saved.Local.Digest
		f.record.Remote = saved.Remote
	}
	f.record.Local = r.entry()
	r.floor = f
	if p.poll != nil {
		p.poll.projection.floor = f
	}
	return nil
}

// Preflight and recovery only validate. Persist on listener startup and
// before making a changed projection available for authorization.
func (r *directoryRestrictions) persist() bool {
	f := r.floor
	if f == nil {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.blocked {
		return false
	}
	if !f.dirty && (r.path != "" && r.digest == f.record.Local.Digest || r.path == "" && f.record.Remote != nil && r.digest == f.record.Remote.Digest) {
		return true
	}
	entry := r.entry()
	if r.path == "" {
		f.record.Remote = &entry
	} else {
		f.record.Local = entry
	}
	f.record.Checksum = f.record.checksum()
	raw, err := json.Marshal(f.record, json.Deterministic(true))
	if err != nil || len(raw) > 2<<20 {
		f.blocked = true
		return false
	}
	store := workspace{path: f.path}
	if store.saveFile(raw, func() bool { return true }) != nil {
		f.blocked = true
		return false
	}
	f.dirty = false
	return true
}
