package access

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Account is one person Krino itself knows, with a password it checks.
type Account struct {
	Name string `json:"name"`
	Role Role   `json:"role"`
	// Password is a salted, stretched hash. The password is never stored.
	Password string `json:"password"`
	// MustChange is set while the password is one somebody else chose:
	// the person replaces it the first time they sign in.
	MustChange bool      `json:"must_change,omitempty"`
	Disabled   bool      `json:"disabled,omitempty"`
	Added      time.Time `json:"added"`
	Changed    time.Time `json:"password_changed,omitzero"`
}

// Provider is the organisation's identity provider, reached with OpenID
// Connect. People who sign in through it get the role their group maps to.
type Provider struct {
	// Label is what the sign-in button says, such as "Company sign-in".
	Label    string `json:"label,omitempty"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// ClientSecret is a reference, env:NAME or file:/path, never the value.
	// It is empty for a client that has no secret and relies on PKCE.
	ClientSecret string `json:"client_secret,omitempty"`
	// GroupsClaim names the claim that lists a person's groups. A dot
	// reaches into a nested claim, such as realm_access.roles.
	GroupsClaim string `json:"groups_claim,omitempty"`
	// Groups maps a group at the provider to a role here.
	Groups map[string]Role `json:"groups,omitempty"`
	// People maps one person's verified email address to a role, for a
	// provider that does not send groups.
	People map[string]Role `json:"people,omitempty"`
	Scopes []string        `json:"scopes,omitempty"`
	// CAFile is a PEM file to trust in addition to the system's, for a
	// provider whose certificate comes from a private authority.
	CAFile string `json:"ca_file,omitempty"`
}

type accountsFile struct {
	Version  int       `json:"version"`
	Accounts []Account `json:"accounts"`
	Provider *Provider `json:"provider,omitempty"`
}

// Store is the file that holds the accounts and the provider's settings.
// It is private to whoever runs the console.
type Store struct {
	Path string

	mu sync.Mutex
	// seen is the accounts as last read, kept while the file is unchanged.
	seen     map[string]Account
	seenAt   time.Time
	seenSize int64
}

const (
	storeLimit  = 4 << 20
	maxAccounts = 2000
	// Iterations follows current guidance for PBKDF2 with HMAC-SHA-256.
	// PBKDF2 is used because it is available where only approved
	// cryptography may run.
	iterations  = 600_000
	minPassword = 12
	maxPassword = 256
)

var (
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

	// ErrSignIn is the one answer to a sign-in that did not work, whatever
	// the reason, so that it does not say which names exist.
	ErrSignIn = errors.New("that name and password do not match an account")
	// ErrLastAdmin is returned rather than leave nobody able to manage
	// the console.
	ErrLastAdmin = errors.New("that would leave no administrator who can sign in")
)

// CleanName puts a sign-in name in the one form Krino stores.
func CleanName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRE.MatchString(name) {
		return "", errors.New("a sign-in name is 1 to 64 lowercase letters, digits, dots, dashes, underscores or @, starting with a letter or digit")
	}
	return name, nil
}

// CheckPassword says whether a password is acceptable for a person. Length
// is what makes a password hard to guess, so that is what is asked for.
func CheckPassword(name, password string) error {
	switch {
	case len(password) < minPassword:
		return fmt.Errorf("a password needs at least %d characters", minPassword)
	case len(password) > maxPassword:
		return fmt.Errorf("a password can be at most %d characters", maxPassword)
	case strings.EqualFold(password, name):
		return errors.New("a password cannot be the sign-in name")
	}
	return nil
}

// TemporaryPassword makes a password for someone else to use once.
func TemporaryPassword() string {
	t := rand.Text()
	return t[0:5] + "-" + t[5:10] + "-" + t[10:15] + "-" + t[15:20]
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$" + strconv.Itoa(iterations) + "$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}

// matches reports whether a password is the one a hash was made from.
func matches(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil || n < 100_000 || n > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(want) < 16 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, n, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// decoy is checked when a name is unknown, so that an unknown name takes as
// long to refuse as a wrong password.
var decoy = sync.OnceValue(func() string {
	h, _ := hashPassword(rand.Text())
	return h
})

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
	f.Version = 1
	sort.Slice(f.Accounts, func(i, j int) bool { return f.Accounts[i].Name < f.Accounts[j].Name })
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	return fileguard.Replace(s.Path, func(w io.Writer) error { _, err := w.Write(append(data, '\n')); return err })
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

// Provider returns the identity provider's settings, or nil.
func (s *Store) Provider() (*Provider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return f.Provider, err
}

// InUse reports whether sign-in has been set up at all: an account exists
// or a provider is configured.
func (s *Store) InUse() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	return len(f.Accounts) > 0 || f.Provider != nil, err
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

// Add creates an account. mustChange is set when the password was chosen
// by somebody other than the person it is for.
func (s *Store) Add(name string, role Role, password string, mustChange bool) error {
	name, err := CleanName(name)
	if err != nil {
		return err
	}
	if !role.Valid() {
		return fmt.Errorf("%q is not a role: choose admin, user or auditor", role)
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

// adminsLeft counts the people who could still administer the console.
func adminsLeft(f accountsFile) int {
	n := 0
	for _, a := range f.Accounts {
		if a.Role == Admin && !a.Disabled {
			n++
		}
	}
	if f.Provider != nil {
		for _, r := range f.Provider.Groups {
			if r == Admin {
				n++
			}
		}
		for _, r := range f.Provider.People {
			if r == Admin {
				n++
			}
		}
	}
	return n
}

// change applies one edit to one account, and refuses an edit that would
// leave nobody able to administer the console.
func (s *Store) change(name string, edit func(*Account) error, remove bool) error {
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
	} else if err := edit(&f.Accounts[at]); err != nil {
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
	if !role.Valid() {
		return fmt.Errorf("%q is not a role: choose admin, user or auditor", role)
	}
	return s.change(name, func(a *Account) error { a.Role = role; return nil }, false)
}

// SetDisabled stops an account signing in, or lets it again.
func (s *Store) SetDisabled(name string, disabled bool) error {
	return s.change(name, func(a *Account) error { a.Disabled = disabled; return nil }, false)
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
	return s.change(name, func(a *Account) error {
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
	if !matches(found.Password, password) || found.Disabled || !found.Role.Valid() {
		return Account{}, ErrSignIn
	}
	a := *found
	a.Password = ""
	return a, nil
}

// SetProvider records the identity provider, replacing any earlier one.
func (s *Store) SetProvider(p Provider) error {
	if err := p.check(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	f.Provider = &p
	return s.write(f)
}

// RemoveProvider stops sign-in through the identity provider.
func (s *Store) RemoveProvider() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.read()
	if err != nil {
		return err
	}
	f.Provider = nil
	if len(f.Accounts) > 0 && adminsLeft(f) == 0 {
		return ErrLastAdmin
	}
	return s.write(f)
}

// Still reports whether an account can still be signed in as, and with what
// role now. It is asked on every request, so that removing someone,
// stopping them or changing their role takes effect at once however it was
// done, including from the command line while the console runs.
func (s *Store) Still(name string) (Role, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	info, err := os.Stat(s.Path)
	if err != nil {
		return "", false
	}
	if s.seen == nil || !info.ModTime().Equal(s.seenAt) || info.Size() != s.seenSize {
		f, err := s.read()
		if err != nil {
			return "", false
		}
		s.seen = map[string]Account{}
		for _, a := range f.Accounts {
			s.seen[a.Name] = a
		}
		s.seenAt, s.seenSize = info.ModTime(), info.Size()
	}
	a, ok := s.seen[name]
	if !ok || a.Disabled || !a.Role.Valid() {
		return "", false
	}
	return a.Role, true
}
