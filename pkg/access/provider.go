package access

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/privatefile"
)

// An identity provider is where an organisation already keeps its people.
// Krino can ask three kinds who someone is:
//
//   - OpenID Connect and SAML 2.0, where the person signs in at the provider
//     and Krino never sees their password. Microsoft Entra ID, Google, AWS
//     IAM Identity Center, Amazon Cognito, Okta, Ping and Keycloak are all
//     reached one of these two ways.
//   - LDAP, including Active Directory, where the person types their
//     directory password into Krino's sign-in page and Krino checks it with
//     the directory, then forgets it.
//
// Several can be set up at once. Whichever one vouches for a person, what
// that person may do is decided here: by the groups they are in, their
// email address, or its domain, each mapped to a role.

// The kinds of identity provider.
const (
	KindOIDC = "oidc"
	KindSAML = "saml"
	KindLDAP = "ldap"
)

// ErrNoRole is returned when a provider vouches for someone who has not
// been given a role in Krino.
var ErrNoRole = errors.New("signed in at the provider, but not given a role in Krino")

// Identity is who a provider says signed in. What that lets them do is
// worked out from it afterwards, and again on every request.
type Identity struct {
	Subject string
	Name    string
	Display string
	// Email is set only when the provider stands behind it.
	Email  string
	Groups []string
}

// Provider is one identity provider's settings.
type Provider struct {
	// Name is a short name of your own for it, used in addresses.
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Label is what the sign-in page calls it, such as "Example Corp".
	Label string `json:"label,omitempty"`

	// Who gets which role. Someone matched more than once holds every
	// role they matched.
	Groups  map[string]Role `json:"groups,omitempty"`  // a group at the provider
	People  map[string]Role `json:"people,omitempty"`  // one person's email address
	Domains map[string]Role `json:"domains,omitempty"` // everyone with an address at a domain
	// Everyone is given to anybody the provider vouches for.
	Everyone Role `json:"everyone,omitempty"`

	// OpenID Connect.
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	// ClientSecret is a reference, env:NAME or file:/path, never the value.
	ClientSecret string `json:"client_secret,omitempty"`
	// GroupsClaim names the claim that lists a person's groups. A dot
	// reaches into a nested claim, such as realm_access.roles.
	GroupsClaim string   `json:"groups_claim,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`

	// SAML 2.0. These come from the provider's metadata.
	IDPEntity string `json:"idp_entity,omitempty"`
	SSOURL    string `json:"sso_url,omitempty"`
	// IDPCerts are the certificates the provider signs with, as base64.
	// Only a statement signed by one of them is believed.
	IDPCerts []string `json:"idp_certificates,omitempty"`
	// GroupsAttribute and EmailAttribute name the attributes to read.
	// The usual names are tried when they are empty.
	GroupsAttribute string `json:"groups_attribute,omitempty"`
	EmailAttribute  string `json:"email_attribute,omitempty"`

	// LDAP.
	URL      string `json:"url,omitempty"` // ldaps://host or ldap://host
	StartTLS bool   `json:"start_tls,omitempty"`
	// BindDN and BindPassword are the account Krino looks people up with.
	// The password is a reference, env:NAME or file:/path.
	BindDN       string `json:"bind_dn,omitempty"`
	BindPassword string `json:"bind_password,omitempty"`
	UserBase     string `json:"user_base,omitempty"`
	// UserFilter finds a person from the name they typed, written %s.
	UserFilter string `json:"user_filter,omitempty"`
	// GroupBase and GroupFilter find a person's groups when the directory
	// does not list them on the person. %s is the person's entry.
	GroupBase   string `json:"group_base,omitempty"`
	GroupFilter string `json:"group_filter,omitempty"`

	// CAFile is a PEM file to trust in addition to the system's, for a
	// provider whose certificate comes from a private authority.
	CAFile string `json:"ca_file,omitempty"`
}

var providerRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// Title is what a page calls the provider.
func (p Provider) Title() string {
	if p.Label != "" {
		return p.Label
	}
	if p.Kind == KindLDAP {
		return "your directory"
	}
	return "your organisation's sign-in"
}

// mapped lists every role the provider can give.
func (p Provider) mapped() []Role {
	var out []Role
	for _, m := range []map[string]Role{p.Groups, p.People, p.Domains} {
		for _, r := range m {
			out = append(out, r)
		}
	}
	if p.Everyone != "" {
		out = append(out, p.Everyone)
	}
	return out
}

// Roles lists every role the provider's own rules can give.
func (p Provider) Roles() []Role { return p.mapped() }

// Mapping lists who gets which role, as lines for a page.
func (p Provider) Mapping() [][2]string {
	var out [][2]string
	add := func(prefix string, m map[string]Role) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, [2]string{prefix + k, string(m[k])})
		}
	}
	add("Group ", p.Groups)
	add("", p.People)
	add("Anyone at ", p.Domains)
	if p.Everyone != "" {
		out = append(out, [2]string{"Everyone it vouches for", string(p.Everyone)})
	}
	return out
}

// direct lists the roles a provider's own rules give someone, from the
// groups they are in, their address, its domain, or simply being vouched
// for. Krino groups that follow the provider's groups are counted elsewhere.
func (p Provider) direct(groups []string, email string) []Role {
	var out []Role
	held := map[Role]bool{}
	add := func(r Role, ok bool) {
		if ok && r != "" && !held[r] {
			held[r] = true
			out = append(out, r)
		}
	}
	for _, g := range groups {
		r, ok := p.Groups[g]
		if !ok && p.Kind == KindLDAP {
			// A directory does not tell names apart by capitals.
			r, ok = p.Groups[strings.ToLower(g)]
		}
		add(r, ok)
	}
	if email != "" {
		r, ok := p.People[email]
		add(r, ok)
		if _, domain, found := strings.Cut(email, "@"); found {
			r, ok = p.Domains[domain]
			add(r, ok)
		}
	}
	add(p.Everyone, p.Everyone != "")
	return out
}

// loopback reports whether a URL names this machine, the one place an
// unencrypted connection to a provider is accepted, for trying things out.
func loopback(u *url.URL) bool {
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func endpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%q is not a web address", raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback(u)) {
		return nil, fmt.Errorf("%q must start with https://", raw)
	}
	return u, nil
}

func reference(ref, what string) error {
	if ref != "" && !strings.HasPrefix(ref, "env:") && !strings.HasPrefix(ref, "file:") {
		return fmt.Errorf("%s is named by reference, env:NAME or file:/path, never given as a value", what)
	}
	return nil
}

// check puts a provider's settings in order and refuses ones that could
// not work or would not be safe. known says which roles exist.
func (p *Provider) check(known func(Role) bool) error {
	if !providerRE.MatchString(p.Name) {
		return errors.New("give the provider a short name of your own: lowercase letters, digits and dashes")
	}
	if !plainLine(p.Label, 60) && p.Label != "" {
		return errors.New("the label is one short line")
	}
	if p.CAFile != "" && !strings.HasPrefix(p.CAFile, "/") {
		return errors.New("the CA file is named by its full path")
	}
	switch p.Kind {
	case KindOIDC:
		p.Issuer = strings.TrimSpace(p.Issuer)
		u, err := endpoint(p.Issuer)
		if err != nil {
			return fmt.Errorf("the issuer %w", err)
		}
		if u.RawQuery != "" {
			return errors.New("the issuer is the provider's address without a question mark, as the provider documents it")
		}
		if strings.TrimSpace(p.ClientID) == "" || len(p.ClientID) > 256 {
			return errors.New("the client ID the provider gave for Krino is needed")
		}
		if err := reference(p.ClientSecret, "the client secret"); err != nil {
			return err
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
		for _, s := range p.Scopes {
			if s == "" || strings.ContainsAny(s, " \t\n\"\\") {
				return fmt.Errorf("%q is not a scope", s)
			}
		}
	case KindSAML:
		if !plainLine(p.IDPEntity, 1024) {
			return errors.New("the provider's entity ID is needed; it is in the provider's metadata")
		}
		if _, err := endpoint(p.SSOURL); err != nil {
			return fmt.Errorf("the provider's sign-in address %w", err)
		}
		if len(p.IDPCerts) == 0 || len(p.IDPCerts) > 8 {
			return errors.New("the certificate the provider signs with is needed; it is in the provider's metadata")
		}
		if _, err := p.certificates(); err != nil {
			return err
		}
	case KindLDAP:
		u, err := url.Parse(p.URL)
		if err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
			return errors.New("the directory's address looks like ldaps://directory.example.com")
		}
		switch {
		case u.Scheme == "ldaps":
			if p.StartTLS {
				return errors.New("ldaps:// is already encrypted; StartTLS is for ldap://")
			}
		case u.Scheme == "ldap" && (p.StartTLS || loopback(u)):
		case u.Scheme == "ldap":
			return errors.New("people's passwords are not sent to a directory unencrypted: use ldaps://, or ldap:// with StartTLS")
		default:
			return errors.New("the directory's address starts with ldaps:// or ldap://")
		}
		if !plainLine(p.UserBase, 1024) {
			return errors.New("say where in the directory people are, for example ou=people,dc=example,dc=com")
		}
		if p.UserFilter == "" {
			p.UserFilter = "(uid=%s)"
		}
		if strings.Count(p.UserFilter, "%s") < 1 {
			return errors.New("the filter that finds a person has %s where the name they typed goes, for example (uid=%s)")
		}
		if _, err := compileFilter(strings.ReplaceAll(p.UserFilter, "%s", "x")); err != nil {
			return fmt.Errorf("the filter that finds a person: %w", err)
		}
		if p.GroupBase != "" && p.GroupFilter == "" {
			p.GroupFilter = "(member=%s)"
		}
		if p.GroupFilter != "" {
			if p.GroupBase == "" || !strings.Contains(p.GroupFilter, "%s") {
				return errors.New("finding groups needs where they are, and a filter with %s where the person's entry goes, for example (member=%s)")
			}
			if _, err := compileFilter(strings.ReplaceAll(p.GroupFilter, "%s", "x")); err != nil {
				return fmt.Errorf("the filter that finds groups: %w", err)
			}
		}
		if (p.BindDN == "") != (p.BindPassword == "") {
			return errors.New("the account Krino looks people up with needs both its name and its password")
		}
		if err := reference(p.BindPassword, "the directory password"); err != nil {
			return err
		}
		// A directory does not tell names apart by capitals.
		groups := map[string]Role{}
		for g, r := range p.Groups {
			groups[strings.ToLower(g)] = r
		}
		if len(groups) > 0 {
			p.Groups = groups
		}
	default:
		return errors.New("the kind of provider is oidc, saml or ldap")
	}

	for who, r := range map[string]Role{"everyone": p.Everyone} {
		if r != "" && !known(r) {
			return fmt.Errorf("%s is given %q, which is not a role", who, r)
		}
	}
	for g, r := range p.Groups {
		if g == "" || !known(r) {
			return fmt.Errorf("group %q is mapped to %q, which is not a role", g, r)
		}
	}
	people := map[string]Role{}
	for e, r := range p.People {
		if !strings.Contains(e, "@") || !known(r) {
			return fmt.Errorf("%q is mapped to %q: a person is named by email address and given a role that exists", e, r)
		}
		people[strings.ToLower(e)] = r
	}
	if len(people) > 0 {
		p.People = people
	}
	domains := map[string]Role{}
	for d, r := range p.Domains {
		d = strings.ToLower(strings.TrimPrefix(d, "@"))
		if d == "" || strings.ContainsAny(d, "@ /") || !strings.Contains(d, ".") || !known(r) {
			return fmt.Errorf("%q is mapped to %q: a domain looks like example.com and is given a role that exists", d, r)
		}
		domains[d] = r
	}
	if len(domains) > 0 {
		p.Domains = domains
	}
	return nil
}

// secret resolves a reference to its value. A file must be private to
// whoever runs the console: a secret other accounts can read is not one.
func secret(ref string) (string, error) {
	switch {
	case ref == "":
		return "", nil
	case strings.HasPrefix(ref, "env:"):
		v := os.Getenv(strings.TrimPrefix(ref, "env:"))
		if v == "" {
			return "", fmt.Errorf("the environment variable %s is not set", strings.TrimPrefix(ref, "env:"))
		}
		return v, nil
	case strings.HasPrefix(ref, "file:"):
		raw, err := privatefile.Read(strings.TrimPrefix(ref, "file:"), 64<<10)
		if err != nil {
			return "", fmt.Errorf("%s must be a file, named by its full path, that only you can read", strings.TrimPrefix(ref, "file:"))
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", errors.New("a secret is named by reference, env:NAME or file:/path")
}

// trust is the certificate authorities believed for a provider: the
// system's, and one more when the provider's comes from a private one.
func trust(caFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile == "" {
		return cfg, nil
	}
	pem, err := fileguard.Read(caFile, 1<<20, false)
	if err != nil {
		return nil, fmt.Errorf("the CA file %s could not be read: %w", caFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

func providerClient(caFile string) (*http.Client, error) {
	cfg, err := trust(caFile)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = cfg
	return &http.Client{Timeout: 20 * time.Second, Transport: transport,
		// The provider's own addresses are used as published. Being
		// sent somewhere else is not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
