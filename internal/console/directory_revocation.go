package console

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"path/filepath"
	"sync"
	"time"
)

// A local restrictions file may only narrow existing, certificate-bound
// grants. At startup it must exactly match the administrator's pin. While
// running, accept suspensions and later cutoffs, never a restoration of rights.
type directoryRestrictions struct {
	mu     sync.Mutex
	floor  *directoryFloor
	sync   *directorySync
	path   string
	digest string
	states map[string]directoryState
}

type directoryState struct {
	State string `json:"state"`
	After int64  `json:"checked_after,omitempty"`
}

func openDirectoryRestrictions(p *directoryPolicy) (*directoryRestrictions, error) {
	var cfg struct {
		Path   string         `json:"path"`
		Pin    string         `json:"sha256"`
		Signed jsontext.Value `json:"signed_sync,omitempty"`
	}
	if json.Unmarshal(p.Revocations, &cfg, json.RejectUnknownMembers(true)) != nil ||
		!filepath.IsAbs(cfg.Path) || filepath.Clean(cfg.Path) != cfg.Path || !keyPattern.MatchString(cfg.Pin) {
		return nil, errConfig
	}
	r := &directoryRestrictions{path: cfg.Path}
	if cfg.Signed != nil {
		syncPolicy, err := parseSync(cfg.Signed)
		if err != nil {
			return nil, errConfig
		}
		r.sync = syncPolicy
	}
	if !r.refresh(p) || r.digest != cfg.Pin {
		return nil, errConfig
	}
	return r, nil
}

// Serialize the read as well as the comparison so an older overlapping read
// can never replace a newer decision. A missing or unsafe file, incomplete
// snapshot or reversal denies the request without clearing prior restrictions.
func (r *directoryRestrictions) refresh(p *directoryPolicy) bool {
	raw, err := privateFile(r.path, 256<<10)
	if err != nil {
		return false
	}
	digest := hashHex(raw)
	if r.sync != nil {
		return r.applySigned(p, raw, digest, time.Now().Unix())
	}
	if digest == r.digest {
		return true
	}
	var doc struct {
		Schema   string                    `json:"schema"`
		Realm    string                    `json:"realm"`
		Subjects map[string]directoryState `json:"subjects"`
	}
	if json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)) != nil ||
		doc.Schema != "krino.directory-revocations/v1" || doc.Realm != p.Realm || len(doc.Subjects) != len(p.Required) {
		return false
	}
	for subject := range p.Required {
		state := doc.Subjects[subject]
		old := r.states[subject]
		switch state.State {
		case "suspended":
			if state.After != 0 {
				return false
			}
		case "active":
			if state.After <= 0 || old.State == "suspended" || state.After < old.After {
				return false
			}
		default:
			return false
		}
	}
	r.states, r.digest = doc.Subjects, digest
	return true
}

func (r *directoryRestrictions) allows(p *directoryPolicy, subject string, checked int64, saml *samlSession) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.refresh(p) || !r.persist() {
		return false
	}
	state := r.states[subject]
	// iat already bounds the membership lookup. A freshly issued token based
	// on stale directory or SAML context is insufficient after a cutoff.
	return state.State == "active" && checked > state.After && (saml == nil || saml.Authenticated > state.After)
}
