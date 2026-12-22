package access

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Account is one person Krino itself knows, with a password it checks.
type Account struct {
	Name string `json:"name"`
	Role Role   `json:"role"`
	// Extra are permissions this one person holds on top of their role.
	Extra []Permission `json:"also_allowed,omitempty"`
	// Password is a salted, stretched hash. The password is never stored.
	Password string `json:"password"`
	// MustChange is set while the password is one somebody else chose:
	// the person replaces it the first time they sign in.
	MustChange bool      `json:"must_change,omitempty"`
	Disabled   bool      `json:"disabled,omitempty"`
	Added      time.Time `json:"added"`
	Changed    time.Time `json:"password_changed,omitzero"`
}

type accountsFile struct {
	Version   int          `json:"version"`
	Accounts  []Account    `json:"accounts"`
	Roles     []CustomRole `json:"roles,omitempty"`
	Groups    []Group      `json:"groups,omitempty"`
	Providers []Provider   `json:"providers,omitempty"`
	Settings  Settings     `json:"settings,omitzero"`
}

// Store is the file that holds the accounts, the roles an administrator
// made, and the identity providers' settings. It is private to whoever
// runs the console.
type Store struct {
	Path string

	mu sync.Mutex
	// seen is the file as last read, kept while the file is unchanged.
	seen     *accountsFile
	seenAt   time.Time
	seenSize int64
}

const (
	storeLimit   = 8 << 20
	maxAccounts  = 2000
	maxRoles     = 50
	maxProviders = 20
	maxGroups    = 500
)

var roleRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

func (s *Store) read() (accountsFile, error) {
	var f accountsFile
	raw, err := fileguard.Read(s.Path, storeLimit, true)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, fmt.Errorf("%s must be a file only you can read: %w", s.Path, err)
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return f, fmt.Errorf("%s: %w", s.Path, err)
	}
	return f, nil
}

func (s *Store) write(f accountsFile) error {
	f.Version = 2
	sort.Slice(f.Accounts, func(i, j int) bool { return f.Accounts[i].Name < f.Accounts[j].Name })
	sort.Slice(f.Roles, func(i, j int) bool { return f.Roles[i].Name < f.Roles[j].Name })
	sort.Slice(f.Providers, func(i, j int) bool { return f.Providers[i].Name < f.Providers[j].Name })
	sort.Slice(f.Groups, func(i, j int) bool { return f.Groups[i].Name < f.Groups[j].Name })
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	s.seen = nil
	return fileguard.Replace(s.Path, func(w io.Writer) error { _, err := w.Write(append(data, '\n')); return err })
}

// role finds a role by name, built in or made.
func (f accountsFile) role(name Role) (RoleInfo, bool) {
	if name.BuiltIn() {
		return builtinInfo(name), true
	}
	for _, r := range f.Roles {
		if r.Name == name {
			return RoleInfo{Name: r.Name, Label: r.Label, Summary: r.Summary, Permissions: r.Permissions}, true
		}
	}
	return RoleInfo{}, false
}

func (f accountsFile) knows(name Role) bool { _, ok := f.role(name); return ok }

// grant works out what a set of roles, and any extra permissions, allow.
// It fails when none of the roles exists any more.
func (f accountsFile) grant(roles []Role, extra []Permission) (Grant, bool) {
	g := Grant{Allowed: Allowed{}}
	var labels []string
	seen := map[Role]bool{}
	for _, name := range roles {
		info, ok := f.role(name)
		if !ok || seen[name] {
			continue
		}
		seen[name] = true
		labels = append(labels, info.Label)
		for _, p := range info.Permissions {
			g.Allowed[p] = true
		}
	}
	if len(labels) == 0 {
		return Grant{}, false
	}
	more := 0
	for _, p := range extra {
		if p.Valid() && !g.Allowed[p] {
			g.Allowed[p] = true
			more++
		}
	}
	g.Label = describe(labels, more)
	return g, true
}

// Grant is what someone may do, and how a page describes them.
type Grant struct {
	Allowed Allowed
	Label   string
}

// current returns the file, read again only when it has changed. It is
// what every request is checked against, so that a change to a person or a
// role applies at once however it was made, including from the command
// line while the console runs.
func (s *Store) current() (*accountsFile, bool) {
	info, err := os.Stat(s.Path)
	if err != nil {
		return nil, false
	}
	if s.seen == nil || !info.ModTime().Equal(s.seenAt) || info.Size() != s.seenSize {
		f, err := s.read()
		if err != nil {
			return nil, false
		}
		s.seen, s.seenAt, s.seenSize = &f, info.ModTime(), info.Size()
	}
	return s.seen, true
}

// Grant works out what a set of roles and extra permissions allow now.
func (s *Store) Grant(roles []Role, extra []Permission) (Grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.current()
	if !ok {
		return Grant{}, false
	}
	return f.grant(roles, extra)
}

// Still reports whether an account can still be signed in as, and returns
// it as it is now.
func (s *Store) Still(name string) (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.current()
	if !ok {
		return Account{}, false
	}
	for _, a := range f.Accounts {
		if a.Name == name {
			a.Password = ""
			return a, !a.Disabled && f.knows(a.Role)
		}
	}
	return Account{}, false
}

// Accounts lists the accounts, without their password hashes.
func (s *Store) Accounts() ([]Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return nil, err
	}
	for i := range f.Accounts {
		f.Accounts[i].Password = ""
	}
	return f.Accounts, nil
}

// Providers returns the identity providers' settings.
func (s *Store) Providers() ([]Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return f.Providers, err
}

// RoleList returns every role: the three built in, then those made.
func (s *Store) RoleList() ([]RoleInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return nil, err
	}
	var out []RoleInfo
	for _, r := range Roles {
		out = append(out, builtinInfo(r))
	}
	for _, r := range f.Roles {
		info, _ := f.role(r.Name)
		out = append(out, info)
	}
	return out, nil
}

// InUse reports whether sign-in has been set up at all: an account exists
// or a provider is configured.
func (s *Store) InUse() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return len(f.Accounts) > 0 || len(f.Providers) > 0, err
}

// Find returns one account, without its password hash.
func (s *Store) Find(name string) (Account, bool, error) {
	all, err := s.Accounts()
	if err != nil {
		return Account{}, false, err
	}
	for _, a := range all {
		if a.Name == name {
			return a, true, nil
		}
	}
	return Account{}, false, nil
}

func noSuchRole(role Role) error {
	return fmt.Errorf("%q is not a role: choose admin, user, auditor, or a role you have made", role)
}

// Add creates an account. mustChange is set when the password was chosen
// by somebody other than the person it is for.
func (s *Store) Add(name string, role Role, password string, mustChange bool) error {
	name, err := CleanName(name)
	if err != nil {
		return err
	}
	if err := CheckPassword(name, password); err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	if len(password) < f.Settings.Filled().MinPassword {
		return fmt.Errorf("a password needs at least %d characters", f.Settings.Filled().MinPassword)
	}
	if !f.knows(role) {
		return noSuchRole(role)
	}
	if len(f.Accounts) >= maxAccounts {
		return errors.New("there are too many accounts; use an identity provider for a group this large")
	}
	for _, a := range f.Accounts {
		if a.Name == name {
			return fmt.Errorf("there is already an account called %q", name)
		}
	}
	now := time.Now().UTC()
	f.Accounts = append(f.Accounts, Account{Name: name, Role: role, Password: hash, MustChange: mustChange, Added: now, Changed: now})
	if adminsLeft(f) == 0 {
		return errors.New("the first account must be an administrator, so that somebody can manage the others")
	}
	return s.write(f)
}

// adminsLeft counts the ways somebody could still administer the console:
// an account that is an administrator, by its own role or through a group,
// or a provider or a provider's group that makes people one.
func adminsLeft(f accountsFile) int {
	n := 0
	enabled := map[string]bool{}
	for _, a := range f.Accounts {
		enabled[a.Name] = !a.Disabled
		if a.Role == Admin && !a.Disabled {
			n++
		}
	}
	for _, p := range f.Providers {
		for _, r := range p.mapped() {
			if r == Admin {
				n++
			}
		}
	}
	for _, g := range f.Groups {
		admin := false
		for _, r := range g.Roles {
			admin = admin || r == Admin
		}
		if !admin {
			continue
		}
		n += len(g.Sources)
		for _, m := range g.Members {
			if enabled[m] {
				n++
			}
		}
	}
	return n
}

// change applies one edit to one account, and refuses an edit that would
// leave nobody able to administer the console.
func (s *Store) change(name string, edit func(*accountsFile, *Account) error, remove bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	at := -1
	for i := range f.Accounts {
		if f.Accounts[i].Name == name {
			at = i
		}
	}
	if at < 0 {
		return fmt.Errorf("there is no account called %q", name)
	}
	if remove {
		f.Accounts = append(f.Accounts[:at], f.Accounts[at+1:]...)
		for i := range f.Groups {
			var kept []string
			for _, m := range f.Groups[i].Members {
				if m != name {
					kept = append(kept, m)
				}
			}
			f.Groups[i].Members = kept
		}
	} else if err := edit(&f, &f.Accounts[at]); err != nil {
		return err
	}
	if adminsLeft(f) == 0 {
		return ErrLastAdmin
	}
	return s.write(f)
}

// Remove deletes an account.
func (s *Store) Remove(name string) error { return s.change(name, nil, true) }

// SetRole changes what an account may do.
func (s *Store) SetRole(name string, role Role) error {
	return s.change(name, func(f *accountsFile, a *Account) error {
		if !f.knows(role) {
			return noSuchRole(role)
		}
		a.Role = role
		return nil
	}, false)
}

// SetExtra sets the permissions one person holds on top of their role.
func (s *Store) SetExtra(name string, extra []Permission) error {
	clean, ok := cleanPermissions(extra)
	if !ok {
		return errors.New("one of those is not a permission (krino ui permissions lists them)")
	}
	return s.change(name, func(_ *accountsFile, a *Account) error { a.Extra = clean; return nil }, false)
}

// SetDisabled stops an account signing in, or lets it again.
func (s *Store) SetDisabled(name string, disabled bool) error {
	return s.change(name, func(_ *accountsFile, a *Account) error { a.Disabled = disabled; return nil }, false)
}

// SetPassword replaces an account's password.
func (s *Store) SetPassword(name, password string, mustChange bool) error {
	if err := CheckPassword(name, password); err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	return s.change(name, func(f *accountsFile, a *Account) error {
		if len(password) < f.Settings.Filled().MinPassword {
			return fmt.Errorf("a password needs at least %d characters", f.Settings.Filled().MinPassword)
		}
		if matches(a.Password, password) {
			return errors.New("choose a password different from the current one")
		}
		a.Password, a.MustChange, a.Changed = hash, mustChange, time.Now().UTC()
		return nil
	}, false)
}

// Verify checks a name and password. Every failure is ErrSignIn.
func (s *Store) Verify(name, password string) (Account, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	s.mu.Lock()
	f, err := s.read()
	s.mu.Unlock()
	if err != nil {
		return Account{}, err
	}
	var found *Account
	for i := range f.Accounts {
		if f.Accounts[i].Name == name {
			found = &f.Accounts[i]
		}
	}
	if len(password) > maxPassword {
		password = password[:maxPassword]
	}
	if found == nil {
		matches(decoy(), password)
		return Account{}, ErrSignIn
	}
	if !matches(found.Password, password) || found.Disabled || !f.knows(found.Role) {
		return Account{}, ErrSignIn
	}
	a := *found
	a.Password = ""
	return a, nil
}

func plainLine(v string, limit int) bool {
	return v != "" && len(v) <= limit && strings.IndexFunc(v, unicode.IsControl) < 0
}

// PutRole makes a role, or with replace changes one already made. Changing
// a role changes what everyone who has it may do, from their next request.
func (s *Store) PutRole(r CustomRole, replace bool) error {
	if r.Name.BuiltIn() {
		return fmt.Errorf("%q is built in and cannot be changed; make a role of your own", r.Name)
	}
	if !roleRE.MatchString(string(r.Name)) {
		return errors.New("a role's name is 2 to 32 lowercase letters, digits and dashes, starting with a letter")
	}
	r.Label, r.Summary = strings.TrimSpace(r.Label), strings.TrimSpace(r.Summary)
	if r.Label == "" {
		r.Label = strings.ToUpper(string(r.Name[:1])) + strings.ReplaceAll(string(r.Name[1:]), "-", " ")
	}
	if !plainLine(r.Label, 60) || r.Summary != "" && !plainLine(r.Summary, 200) {
		return errors.New("a role's label is one short line, and its description at most a sentence or two")
	}
	clean, ok := cleanPermissions(r.Permissions)
	if !ok {
		return errors.New("one of those is not a permission (krino ui permissions lists them)")
	}
	if len(clean) == 0 {
		return errors.New("a role allows at least one thing")
	}
	r.Permissions = clean
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	for i := range f.Roles {
		if f.Roles[i].Name == r.Name {
			if !replace {
				return fmt.Errorf("there is already a role called %q", r.Name)
			}
			f.Roles[i] = r
			return s.write(f)
		}
	}
	if replace {
		return fmt.Errorf("there is no role called %q", r.Name)
	}
	if len(f.Roles) >= maxRoles {
		return errors.New("there are too many roles")
	}
	f.Roles = append(f.Roles, r)
	return s.write(f)
}

// RemoveRole deletes a role nobody has.
func (s *Store) RemoveRole(name Role) error {
	if name.BuiltIn() {
		return fmt.Errorf("%q is built in and cannot be removed", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	at := -1
	for i := range f.Roles {
		if f.Roles[i].Name == name {
			at = i
		}
	}
	if at < 0 {
		return fmt.Errorf("there is no role called %q", name)
	}
	n := 0
	for _, a := range f.Accounts {
		if a.Role == name {
			n++
		}
	}
	if n > 0 {
		return fmt.Errorf("%d people have this role. Give them another first", n)
	}
	for _, p := range f.Providers {
		for _, r := range p.mapped() {
			if r == name {
				return fmt.Errorf("the identity provider %q gives people this role. Change that first", p.Name)
			}
		}
	}
	for _, g := range f.Groups {
		for _, r := range g.Roles {
			if r == name {
				return fmt.Errorf("the group %q gives people this role. Change that first", g.Label)
			}
		}
	}
	f.Roles = append(f.Roles[:at], f.Roles[at+1:]...)
	return s.write(f)
}

// PutProvider records an identity provider, replacing one of the same name.
func (s *Store) PutProvider(p Provider) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	if err := p.check(f.knows); err != nil {
		return err
	}
	for i := range f.Providers {
		if f.Providers[i].Name == p.Name {
			f.Providers[i] = p
			return s.write(f)
		}
	}
	if len(f.Providers) >= maxProviders {
		return errors.New("there are too many identity providers")
	}
	f.Providers = append(f.Providers, p)
	return s.write(f)
}

// RemoveProvider stops sign-in through one identity provider.
func (s *Store) RemoveProvider(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	at := -1
	for i := range f.Providers {
		if f.Providers[i].Name == name {
			at = i
		}
	}
	if at < 0 {
		return fmt.Errorf("there is no identity provider called %q", name)
	}
	f.Providers = append(f.Providers[:at], f.Providers[at+1:]...)
	// Groups stop following it; they keep what they give and anyone put
	// in by hand.
	for i := range f.Groups {
		var kept []Source
		for _, src := range f.Groups[i].Sources {
			if src.Provider != name {
				kept = append(kept, src)
			}
		}
		f.Groups[i].Sources = kept
	}
	if len(f.Accounts)+len(f.Providers) > 0 && adminsLeft(f) == 0 {
		return ErrLastAdmin
	}
	return s.write(f)
}
