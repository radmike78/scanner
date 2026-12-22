package access

import (
	"errors"
	"fmt"
	"strings"
)

// A group is how permissions are given to many people at once. It carries
// roles, and optionally more permissions, and everyone in it holds them.
//
// People are in a group in two ways. A Krino account is put in by hand.
// And a group can be kept in step with groups at an identity provider:
// whoever is in one of those is in this one, for as long as they are. That
// is checked when they sign in, and for a directory again on a schedule,
// so that taking someone out of the directory's group takes them out here.

// Source is a group at an identity provider that a Krino group follows.
type Source struct {
	Provider string `json:"provider"`
	Group    string `json:"group"`
}

// Group gives its members roles and permissions.
type Group struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Summary string `json:"summary,omitempty"`
	// Roles and Extra are what being in the group gives.
	Roles []Role       `json:"roles,omitempty"`
	Extra []Permission `json:"also_allowed,omitempty"`
	// Members are the Krino accounts put in by hand.
	Members []string `json:"members,omitempty"`
	// Sources are the provider groups this one follows.
	Sources []Source `json:"synced_from,omitempty"`
}

// Settings are the choices an administrator can make about signing in.
// Zero means the usual value.
type Settings struct {
	IdleMinutes  int `json:"idle_minutes,omitempty"`  // signed out after this long unused
	SessionHours int `json:"session_hours,omitempty"` // signed out after this long regardless
	MinPassword  int `json:"min_password,omitempty"`  // shortest password for a Krino account
	WrongTries   int `json:"wrong_tries,omitempty"`   // wrong passwords before a name is locked for a while
	SyncMinutes  int `json:"sync_minutes,omitempty"`  // how often directory groups are checked again
}

// Filled returns the settings with the usual value wherever none was chosen.
func (s Settings) Filled() Settings {
	usual := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	usual(&s.IdleMinutes, 60)
	usual(&s.SessionHours, 10)
	usual(&s.MinPassword, minPassword)
	usual(&s.WrongTries, 5)
	usual(&s.SyncMinutes, 15)
	return s
}

func (s Settings) check() error {
	f := s.Filled()
	within := func(what string, v, low, high int) error {
		if v < low || v > high {
			return fmt.Errorf("%s is between %d and %d", what, low, high)
		}
		return nil
	}
	return errors.Join(
		within("minutes unused before signing out", f.IdleMinutes, 5, 24*60),
		within("hours before signing out regardless", f.SessionHours, 1, 72),
		// The shortest password can be made longer, never shorter.
		within("the shortest password", f.MinPassword, minPassword, 64),
		within("wrong passwords before a lockout", f.WrongTries, 3, 20),
		within("minutes between checks of directory groups", f.SyncMinutes, 5, 24*60),
	)
}

// Who is someone to work out permissions for: a Krino account, or a person
// an identity provider vouched for, with the groups and address it gave.
type Who struct {
	// Account is the Krino account's name, when that is what they are.
	Account string
	// Provider, Groups and Email describe someone from a provider.
	Provider string
	Groups   []string
	Email    string
}

// follows reports whether a Krino group follows one of a person's provider
// groups. A directory does not tell names apart by capitals.
func (g Group) follows(provider, kind string, groups []string) bool {
	for _, src := range g.Sources {
		if src.Provider != provider {
			continue
		}
		for _, have := range groups {
			if have == src.Group || kind == KindLDAP && strings.EqualFold(have, src.Group) {
				return true
			}
		}
	}
	return false
}

func (g Group) has(account string) bool {
	for _, m := range g.Members {
		if m == account {
			return true
		}
	}
	return false
}

// grantFor works out everything a person holds: from their own role and
// extra permissions, from what their provider gives them directly, and from
// every group they are in. ok is false when that comes to no role at all.
func (f accountsFile) grantFor(w Who) (Grant, []Role, bool) {
	var roles []Role
	var extra []Permission
	kind := ""
	if w.Account != "" {
		for _, a := range f.Accounts {
			if a.Name == w.Account && !a.Disabled {
				roles, extra = append(roles, a.Role), append(extra, a.Extra...)
			}
		}
	} else {
		var from *Provider
		for i := range f.Providers {
			if f.Providers[i].Name == w.Provider {
				from = &f.Providers[i]
			}
		}
		if from == nil {
			// The provider that vouched for them has been removed.
			return Grant{}, nil, false
		}
		kind = from.Kind
		roles = append(roles, from.direct(w.Groups, w.Email)...)
	}
	for _, g := range f.Groups {
		if w.Account != "" && g.has(w.Account) || w.Account == "" && g.follows(w.Provider, kind, w.Groups) {
			roles, extra = append(roles, g.Roles...), append(extra, g.Extra...)
		}
	}
	// Extra permissions alone are not enough: a person holds a role, and
	// may hold more besides.
	grant, ok := f.grant(roles, extra)
	return grant, roles, ok
}

// GrantFor works out what someone may do now.
func (s *Store) GrantFor(w Who) (Grant, []Role, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.current()
	if !ok {
		return Grant{}, nil, false
	}
	return f.grantFor(w)
}

// Groups lists the groups.
func (s *Store) Groups() ([]Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return f.Groups, err
}

// GroupGrant works out what being in a group gives, whether or not the
// group is saved yet.
func (s *Store) GroupGrant(g Group) Allowed {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.current()
	if !ok {
		return Allowed{}
	}
	grant, _ := f.grant(g.Roles, nil)
	if grant.Allowed == nil {
		grant.Allowed = Allowed{}
	}
	for _, p := range g.Extra {
		if p.Valid() {
			grant.Allowed[p] = true
		}
	}
	return grant.Allowed
}

// PutGroup makes a group, or with replace changes one. What it gives
// changes for everyone in it from their next request.
func (s *Store) PutGroup(g Group, replace bool) error {
	if !roleRE.MatchString(g.Name) {
		return errors.New("a group's name is 2 to 32 lowercase letters, digits and dashes, starting with a letter")
	}
	g.Label, g.Summary = strings.TrimSpace(g.Label), strings.TrimSpace(g.Summary)
	if g.Label == "" {
		g.Label = strings.ToUpper(g.Name[:1]) + strings.ReplaceAll(g.Name[1:], "-", " ")
	}
	if !plainLine(g.Label, 80) || g.Summary != "" && !plainLine(g.Summary, 200) {
		return errors.New("a group's label is one short line, and its description at most a sentence or two")
	}
	extra, ok := cleanPermissions(g.Extra)
	if !ok {
		return errors.New("one of those is not a permission (krino ui permissions lists them)")
	}
	g.Extra = extra
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	seenRole := map[Role]bool{}
	var roles []Role
	for _, r := range g.Roles {
		if !f.knows(r) {
			return noSuchRole(r)
		}
		if !seenRole[r] {
			seenRole[r], roles = true, append(roles, r)
		}
	}
	g.Roles = roles
	if len(g.Extra) > 0 && len(g.Roles) == 0 {
		return errors.New("a group that gives extra permissions gives a role too; choose one, such as Auditor for people who only read")
	}
	seenMember := map[string]bool{}
	var members []string
	for _, m := range g.Members {
		known := false
		for _, a := range f.Accounts {
			known = known || a.Name == m
		}
		if !known {
			return fmt.Errorf("there is no account called %q to put in the group", m)
		}
		if !seenMember[m] {
			seenMember[m], members = true, append(members, m)
		}
	}
	g.Members = members
	seenSource := map[Source]bool{}
	var sources []Source
	for _, src := range g.Sources {
		src.Group = strings.TrimSpace(src.Group)
		known := false
		for _, p := range f.Providers {
			known = known || p.Name == src.Provider
		}
		if !known || !plainLine(src.Group, 1024) {
			return fmt.Errorf("%q is not a group at an identity provider that is set up", src.Provider+": "+src.Group)
		}
		if !seenSource[src] {
			seenSource[src], sources = true, append(sources, src)
		}
	}
	g.Sources = sources
	at := -1
	for i := range f.Groups {
		if f.Groups[i].Name == g.Name {
			at = i
		}
	}
	switch {
	case at >= 0 && !replace:
		return fmt.Errorf("there is already a group called %q", g.Name)
	case at < 0 && replace:
		return fmt.Errorf("there is no group called %q", g.Name)
	case at >= 0:
		f.Groups[at] = g
	case len(f.Groups) >= maxGroups:
		return errors.New("there are too many groups")
	default:
		f.Groups = append(f.Groups, g)
	}
	if adminsLeft(f) == 0 {
		return ErrLastAdmin
	}
	return s.write(f)
}

// RemoveGroup deletes a group. Its members keep whatever else they hold.
func (s *Store) RemoveGroup(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	at := -1
	for i := range f.Groups {
		if f.Groups[i].Name == name {
			at = i
		}
	}
	if at < 0 {
		return fmt.Errorf("there is no group called %q", name)
	}
	f.Groups = append(f.Groups[:at], f.Groups[at+1:]...)
	if adminsLeft(f) == 0 {
		return ErrLastAdmin
	}
	return s.write(f)
}

// Settings returns the sign-in settings, with the usual values filled in.
func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.current()
	if !ok {
		return Settings{}.Filled()
	}
	return f.Settings.Filled()
}

// SetSettings records the sign-in settings.
func (s *Store) SetSettings(v Settings) error {
	if err := v.check(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	f.Settings = v
	return s.write(f)
}
