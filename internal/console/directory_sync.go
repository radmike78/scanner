package console

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
)

// An administrator can opt in to a short-lived, signed full projection of
// active directory members. Removal or group loss suspends the local grant
// until a separately pinned restart. This never creates accounts or roles.
type directorySync struct {
	key      ed25519.PublicKey
	catalog  string
	sequence int64
	issued   int64
	expires  int64
}

type directoryProjection struct {
	Schema   string `json:"schema"`
	Catalog  string `json:"catalog"`
	Realm    string `json:"realm"`
	Revision int64  `json:"revision"`
	Issued   int64  `json:"issued_at"`
	Expires  int64  `json:"expires_at"`
	Active   map[string]struct {
		Group  string `json:"group_id"`
		Cutoff int64  `json:"checked_after"`
	} `json:"active"`
}

func parseSync(raw []byte) (*directorySync, error) {
	var cfg struct {
		Catalog string `json:"catalog"`
		Key     string `json:"ed25519"`
	}
	if json.Unmarshal(raw, &cfg, json.RejectUnknownMembers(true)) != nil || !directoryID.MatchString(cfg.Catalog) {
		return nil, errConfig
	}
	key, ok := canonical(cfg.Key)
	if !ok || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return nil, errConfig
	}
	return &directorySync{key: key, catalog: cfg.Catalog}, nil
}

func (r *directoryRestrictions) applySigned(p *directoryPolicy, raw []byte, digest string, now int64) bool {
	s := r.sync
	if r.digest == digest {
		return now >= s.issued && now < s.expires
	}
	var envelope struct {
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(raw, &envelope, json.RejectUnknownMembers(true)) != nil {
		return false
	}
	payload, ok := canonical(envelope.Payload)
	sig, valid := canonical(envelope.Signature)
	if !ok || !valid || !ed25519.Verify(s.key, payload, sig) {
		return false
	}
	var doc directoryProjection
	if json.Unmarshal(payload, &doc, json.RejectUnknownMembers(true)) != nil ||
		doc.Schema != "krino.directory-sync/v1" || doc.Catalog != s.catalog || doc.Realm != p.Realm ||
		doc.Revision <= s.sequence || doc.Issued <= 0 || doc.Issued < s.issued || doc.Issued > now ||
		doc.Expires <= now || doc.Expires-doc.Issued > p.Age || doc.Active == nil || len(doc.Active) > len(p.Required) {
		return false
	}
	for id, entry := range doc.Active {
		if _, ok := p.Required[id]; !ok || !directoryID.MatchString(entry.Group) || entry.Cutoff <= 0 || entry.Cutoff > doc.Issued {
			return false
		}
	}
	states := make(map[string]directoryState, len(p.Required))
	for id, group := range p.Required {
		info, ok := doc.Active[id]
		prior := r.states[id]
		if !ok || info.Group != group || prior.State == "suspended" {
			states[id] = directoryState{State: "suspended"}
		} else {
			// An outdated cutoff for one user must not discard another suspension.
			states[id] = directoryState{State: "active", After: max(prior.After, info.Cutoff)}
		}
	}
	s.sequence, s.issued, s.expires = doc.Revision, doc.Issued, doc.Expires
	r.states, r.digest = states, digest
	return true
}
