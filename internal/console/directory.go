package console

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"
)

// Optional restriction on previously enrolled, certificate-bound subjects.
// The issuer maps an active AD or LDAP account to an immutable group ID.
// Neither group membership nor an ID token can add a member or assign a role.
type directoryPolicy struct {
	poll         *directoryPoll
	Revocations  jsontext.Value `json:"revocations,omitempty"`
	restrictions *directoryRestrictions
	Realm        string            `json:"realm"`
	Age          int64             `json:"max_age_seconds"`
	Required     map[string]string `json:"required_groups"`
}

type directoryMembership struct {
	Realm   string `json:"realm"`
	Group   string `json:"group_id"`
	Checked int64  `json:"checked_at"`
	Until   int64  `json:"valid_until"`
}

var directoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Keep the raw value at the boundary. A null or malformed policy must not
// silently turn off directory restrictions set by an administrator.
func parseDirectory(raw jsontext.Value) (*directoryPolicy, error) {
	if raw == nil {
		return nil, nil
	}
	var p directoryPolicy
	if json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil ||
		!directoryID.MatchString(p.Realm) || p.Age < 1 || p.Age > 300 ||
		len(p.Required) == 0 || len(p.Required) > 8*128 {
		return nil, errConfig
	}
	for sub, group := range p.Required {
		if !identifier(sub) || !directoryID.MatchString(group) {
			return nil, errConfig
		}
	}
	if p.Revocations != nil {
		guard, err := openDirectoryRestrictions(&p)
		if err != nil {
			return nil, errConfig
		}
		p.restrictions = guard
	}
	return &p, nil
}

func (v *verifier) coversSubjects(subjects map[string]bool) bool {
	if v == nil || v.directory == nil {
		return true
	}
	if len(v.directory.Required) != len(subjects) {
		return false
	}
	for sub := range v.directory.Required {
		if !subjects[sub] {
			return false
		}
	}
	return true
}

// Check the signed claim against the local subject, not a token-selected
// profile. The entire access lifetime must fit inside the membership window.
func (v *verifier) acceptsDirectory(c accessToken, subject string, now int64) bool {
	if v.directory == nil {
		return c.Directory == nil
	}
	group, ok := v.directory.Required[subject]
	var entry directoryMembership
	return ok && json.Unmarshal(c.Directory, &entry, json.RejectUnknownMembers(true)) == nil &&
		entry.Realm == v.directory.Realm && entry.Group == group &&
		entry.Checked > 0 && entry.Checked <= c.Issued &&
		c.Expires-entry.Checked <= v.directory.Age &&
		c.Expires <= entry.Until && now < entry.Until &&
		v.directory.restrictions.allows(v.directory, subject, entry.Checked, c.SAML) &&
		v.directory.poll.allows(subject, entry.Checked, c.SAML)
}
