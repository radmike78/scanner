package main

import (
	"errors"
	"net/http"

	"github.com/radmike78/scanner/pkg/access"
)

// Who can sign in, and what each of them may do.
//
// One rule runs through every change made here: nobody hands out a
// permission they do not hold, and nobody changes a person or a role that
// holds something they do not. Without it, someone trusted only to manage
// people could make themselves, or a friend, an administrator.

var errBeyond = errors.New("that involves a permission you do not hold yourself, so it is not yours to give or take away")

// holds works out what a role and extra permissions come to.
func (s *uiServer) holds(role access.Role, extra []access.Permission) (access.Allowed, bool) {
	g, ok := s.acc.Grant([]access.Role{role}, extra)
	return g.Allowed, ok
}

func permissions(names []string) []access.Permission {
	out := make([]access.Permission, 0, len(names))
	for _, n := range names {
		out = append(out, access.Permission(n))
	}
	return out
}

// people lists who can sign in, the roles there are, and the identity
// providers, for someone who manages either.
func (s *uiServer) people(w http.ResponseWriter, r *http.Request) {
	type permission struct {
		Name    string `json:"name"`
		Label   string `json:"label"`
		Changes bool   `json:"changes"`
		// Mine says the person asking holds it, and so may give it out.
		Mine bool `json:"mine"`
	}
	type person struct {
		Name       string   `json:"name"`
		Role       string   `json:"role"`
		Extra      []string `json:"also_allowed"`
		Disabled   bool     `json:"disabled"`
		MustChange bool     `json:"must_change"`
		// Groups are the groups they have been put in.
		Groups []string `json:"groups"`
		// Locked says they hold something the person asking does not,
		// and so cannot be changed by them.
		Locked bool `json:"locked"`
	}
	type provider struct {
		Name    string      `json:"name"`
		Label   string      `json:"label"`
		Kind    string      `json:"kind"`
		Mapping [][2]string `json:"mapping"`
	}
	sess := who(r)
	out := struct {
		Shared      bool              `json:"shared"`
		Accounts    []person          `json:"accounts"`
		Roles       []access.RoleInfo `json:"roles"`
		Permissions []permission      `json:"permissions"`
		Providers   []provider        `json:"providers"`
	}{Shared: s.shared, Accounts: []person{}, Providers: []provider{}}
	for _, p := range access.Permissions {
		out.Permissions = append(out.Permissions, permission{string(p), p.Label(), p.Changes(), sess.Allowed[p]})
	}
	var err error
	if out.Roles, err = s.acc.RoleList(); err != nil {
		s.refuse(w, http.StatusInternalServerError, "The roles could not be read.")
		return
	}
	labels := map[string]string{}
	for _, role := range out.Roles {
		labels[string(role.Name)] = role.Label
	}
	all, err := s.acc.Accounts()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The accounts could not be read.")
		return
	}
	groups, _ := s.acc.Groups()
	for _, a := range all {
		p := person{Name: a.Name, Role: string(a.Role), Extra: []string{}, Disabled: a.Disabled, MustChange: a.MustChange, Groups: []string{}}
		for _, e := range a.Extra {
			p.Extra = append(p.Extra, string(e))
		}
		for _, g := range groups {
			for _, m := range g.Members {
				if m == a.Name {
					p.Groups = append(p.Groups, g.Label)
				}
			}
		}
		// Everything they hold, through groups as well, decides whether
		// the person asking may change them.
		held := access.Allowed{}
		if g, _, ok := s.acc.GrantFor(access.Who{Account: a.Name}); ok {
			held = g.Allowed
		} else if own, ok := s.holds(a.Role, a.Extra); ok {
			held = own
		}
		p.Locked = !sess.Allowed.Covers(held)
		out.Accounts = append(out.Accounts, p)
	}
	for _, p := range s.provs().list {
		// What a provider maps is shown; how Krino reaches it is not.
		view := provider{Name: p.Name, Label: p.Title(), Kind: p.Kind}
		for _, m := range p.Mapping() {
			view.Mapping = append(view.Mapping, [2]string{m[0], labels[m[1]]})
		}
		out.Providers = append(out.Providers, view)
	}
	s.reply(w, http.StatusOK, out)
}

func (s *uiServer) addPerson(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if !s.read(w, r, &in) {
		return
	}
	if !s.shared {
		s.refuse(w, http.StatusConflict, "This console was started for one person. Whoever runs it adds the first account with: krino ui user add NAME --role admin")
		return
	}
	name, err := access.CleanName(in.Name)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	if held, ok := s.holds(access.Role(in.Role), nil); ok && !who(r).Allowed.Covers(held) {
		s.note(r, "added a person", name, "refused", "as "+in.Role+": more than they hold themselves")
		s.refuse(w, http.StatusForbidden, upperInitial(errBeyond.Error())+".")
		return
	}
	// The password is one Krino makes up, shown once to whoever added
	// them to pass on, and replaced by the person the first time they
	// sign in.
	password := access.TemporaryPassword()
	if err := s.acc.Add(name, access.Role(in.Role), password, true); err != nil {
		s.note(r, "added a person", name, "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	s.note(r, "added a person", name, "ok", "as "+in.Role)
	s.reply(w, http.StatusOK, map[string]string{"name": name, "password": password})
}

// mayChange reports whether the person asking may change an account: they
// must hold everything it holds.
func (s *uiServer) mayChange(r *http.Request, name string) (access.Account, error) {
	a, ok, err := s.acc.Find(name)
	if err != nil {
		return a, err
	}
	if !ok {
		return a, errors.New("there is no account called " + name)
	}
	// Everything they hold counts, whether their own or through a group.
	held, _ := s.holds(a.Role, a.Extra)
	if g, _, ok := s.acc.GrantFor(access.Who{Account: a.Name}); ok {
		held = g.Allowed
	}
	if !who(r).Allowed.Covers(held) {
		return a, errBeyond
	}
	return a, nil
}

func (s *uiServer) changePerson(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Role     string    `json:"role,omitempty"`
		Extra    *[]string `json:"also_allowed,omitempty"`
		Disabled *bool     `json:"disabled,omitempty"`
		Reset    bool      `json:"reset,omitempty"`
	}
	if !s.read(w, r, &in) {
		return
	}
	name, sess := r.PathValue("name"), who(r)
	if name == sess.Name && sess.Source == "account" && !in.Reset {
		s.refuse(w, http.StatusConflict, "Somebody else changes what you yourself may do. That way nobody locks themselves out, or lets themselves in, by accident.")
		return
	}
	out := map[string]string{"name": name}
	what, detail := "changed a person", ""
	a, err := s.mayChange(r, name)
	switch {
	case err != nil:
	case in.Role != "":
		what, detail = "changed a role", "to "+in.Role
		if held, ok := s.holds(access.Role(in.Role), a.Extra); ok && !sess.Allowed.Covers(held) {
			err = errBeyond
		} else {
			err = s.acc.SetRole(name, access.Role(in.Role))
		}
	case in.Extra != nil:
		what = "changed what a person may also do"
		extra := permissions(*in.Extra)
		for _, p := range extra {
			detail += string(p) + " "
		}
		if held, ok := s.holds(a.Role, extra); ok && !sess.Allowed.Covers(held) {
			err = errBeyond
		} else {
			err = s.acc.SetExtra(name, extra)
		}
	case in.Disabled != nil:
		what = "let a person sign in again"
		if *in.Disabled {
			what = "stopped a person signing in"
		}
		err = s.acc.SetDisabled(name, *in.Disabled)
	case in.Reset:
		what = "reset a password"
		out["password"] = access.TemporaryPassword()
		err = s.acc.SetPassword(name, out["password"], true)
	default:
		s.refuse(w, http.StatusBadRequest, "Nothing to change.")
		return
	}
	if err != nil {
		outcome, status := "failed", http.StatusBadRequest
		if errors.Is(err, errBeyond) {
			outcome, status = "refused", http.StatusForbidden
		}
		s.note(r, what, name, outcome, err.Error())
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	if in.Reset || in.Disabled != nil {
		// Signed out everywhere, now. A change of role or permission
		// needs no sign-out: it applies on their very next request.
		s.sessions.EndFor(name, "account", "")
	}
	s.note(r, what, name, "ok", detail)
	s.reply(w, http.StatusOK, out)
}

func (s *uiServer) removePerson(w http.ResponseWriter, r *http.Request) {
	name, sess := r.PathValue("name"), who(r)
	if name == sess.Name && sess.Source == "account" {
		s.refuse(w, http.StatusConflict, "Somebody else removes your account.")
		return
	}
	_, err := s.mayChange(r, name)
	if err == nil {
		err = s.acc.Remove(name)
	}
	if err != nil {
		outcome, status := "failed", http.StatusBadRequest
		if errors.Is(err, errBeyond) {
			outcome, status = "refused", http.StatusForbidden
		}
		s.note(r, "removed a person", name, outcome, err.Error())
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	s.sessions.EndFor(name, "account", "")
	s.note(r, "removed a person", name, "ok", "")
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// putRole makes a role, or changes one that was made here. Changing a role
// changes what everyone who has it may do, from their next request.
func (s *uiServer) putRole(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string   `json:"name"`
		Label   string   `json:"label"`
		Summary string   `json:"summary"`
		Can     []string `json:"can"`
	}
	if !s.read(w, r, &in) {
		return
	}
	sess, existing := who(r), r.PathValue("name")
	role := access.CustomRole{Name: access.Role(in.Name), Label: in.Label, Summary: in.Summary, Permissions: permissions(in.Can)}
	what := "made a role"
	if existing != "" {
		role.Name, what = access.Role(existing), "changed a role's permissions"
	}
	detail := ""
	for _, p := range role.Permissions {
		detail += string(p) + " "
	}
	asked := access.Allowed{}
	for _, p := range role.Permissions {
		if !p.Valid() {
			s.refuse(w, http.StatusBadRequest, "One of those is not a permission.")
			return
		}
		asked[p] = true
	}
	// Both what the role would allow and what it allows now must be
	// within what the person asking holds.
	now, had := s.holds(role.Name, nil)
	var err error
	if !sess.Allowed.Covers(asked) || existing != "" && had && !sess.Allowed.Covers(now) {
		err = errBeyond
	} else {
		err = s.acc.PutRole(role, existing != "")
	}
	if err != nil {
		outcome, status := "failed", http.StatusBadRequest
		if errors.Is(err, errBeyond) {
			outcome, status = "refused", http.StatusForbidden
		}
		s.note(r, what, string(role.Name), outcome, err.Error())
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	s.note(r, what, string(role.Name), "ok", detail)
	s.reply(w, http.StatusOK, map[string]string{"name": string(role.Name)})
}

func (s *uiServer) removeRole(w http.ResponseWriter, r *http.Request) {
	name := access.Role(r.PathValue("name"))
	var err error
	if held, ok := s.holds(name, nil); ok && !who(r).Allowed.Covers(held) {
		err = errBeyond
	} else {
		err = s.acc.RemoveRole(name)
	}
	if err != nil {
		outcome, status := "failed", http.StatusBadRequest
		if errors.Is(err, errBeyond) {
			outcome, status = "refused", http.StatusForbidden
		}
		s.note(r, "removed a role", string(name), outcome, err.Error())
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	s.note(r, "removed a role", string(name), "ok", "")
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}
