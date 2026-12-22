package main

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/access"
)

// Administration from the page: groups, identity providers and sign-in
// settings.
//
// Setting up an identity provider decides who can sign in at all, so it has
// a permission of its own, and what is typed for it is handled like a
// connection's: a secret is kept in a file only the account Krino runs as
// can read, and a certificate authority is pasted rather than named by
// path. A provider added here is in use at once, and the sign-in page then
// offers it; nothing is offered that has not been set up.

// providerPreset fills in what is usual for one type of provider. extra
// holds what that type asks for in place of full addresses.
func providerPreset(kind string, extra map[string]string, p *access.Provider) error {
	label := func(v string) {
		if p.Label == "" {
			p.Label = v
		}
	}
	need := func(key, what string) error {
		if strings.TrimSpace(extra[key]) == "" {
			return fmt.Errorf("%s is needed", what)
		}
		return nil
	}
	switch kind {
	case "oidc", "keycloak":
		p.Kind = access.KindOIDC
	case "entra":
		if err := need("tenant", "the directory (tenant) ID"); err != nil {
			return err
		}
		p.Kind, p.Issuer = access.KindOIDC, "https://login.microsoftonline.com/"+strings.TrimSpace(extra["tenant"])+"/v2.0"
		label("Microsoft")
	case "google":
		p.Kind, p.Issuer = access.KindOIDC, "https://accounts.google.com"
		label("Google")
	case "cognito":
		if err := errors.Join(need("region", "the AWS region"), need("user_pool", "the user pool ID")); err != nil {
			return err
		}
		p.Kind, p.Issuer = access.KindOIDC, "https://cognito-idp."+strings.TrimSpace(extra["region"])+".amazonaws.com/"+strings.TrimSpace(extra["user_pool"])
		if p.GroupsClaim == "" {
			p.GroupsClaim = "cognito:groups"
		}
		label("AWS")
	case "okta":
		if err := need("okta_domain", "your Okta domain"); err != nil {
			return err
		}
		p.Kind, p.Issuer = access.KindOIDC, "https://"+strings.TrimPrefix(strings.TrimSpace(extra["okta_domain"]), "https://")
		if len(p.Scopes) == 0 {
			p.Scopes = []string{"groups"}
		}
		label("Okta")
	case "saml":
		p.Kind = access.KindSAML
	case "aws":
		p.Kind = access.KindSAML
		label("AWS")
	case "ldap":
		p.Kind = access.KindLDAP
	case "active-directory":
		p.Kind = access.KindLDAP
		// People sign in as name, name@example.com or DOMAIN\name.
		if p.UserFilter == "" {
			p.UserFilter = "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)))"
		}
		// In Active Directory groups are put inside groups, and someone in
		// the inner one is expected to count as in the outer one. A
		// person's own entry lists only the groups they are in directly,
		// so the directory is asked to follow the chain.
		if p.GroupFilter == "" {
			p.GroupFilter = "(member:1.2.840.113556.1.4.1941:=%s)"
		}
		if p.GroupBase == "" {
			p.GroupBase = access.DomainOf(p.UserBase)
		}
		label("your Windows sign-in")
	default:
		return fmt.Errorf("%q is not a type of provider Krino knows", kind)
	}
	return nil
}

// providerCheck tries a provider's settings and says what was found.
func providerCheck(ctx context.Context, p access.Provider) (string, error) {
	switch p.Kind {
	case access.KindOIDC:
		// The address to come back to plays no part in this check.
		c, err := access.NewOIDC(p, "https://krino.invalid/auth/provider/return")
		if err != nil {
			return "", err
		}
		if err := c.Check(ctx); err != nil {
			return "", err
		}
		return "The provider answers, describes itself under that issuer, and publishes signing keys Krino can use.\nThe client ID, the secret and the group names are proven the first time somebody signs in.", nil
	case access.KindSAML:
		c, err := access.NewSAML(p, "https://krino.invalid")
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("The provider's certificate is recorded and readable. It runs out on %s.\nThat the provider accepts Krino, and sends groups, is proven the first time somebody signs in.", c.Expires().Format("2 January 2006")), nil
	case access.KindLDAP:
		c, err := access.NewLDAP(p)
		if err != nil {
			return "", err
		}
		n, err := c.Check(ctx)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", fmt.Errorf("the directory answers, but nobody was found under %s with %s. Check where people are and how they are found", p.UserBase, p.UserFilter)
		}
		more := ""
		if n >= 50 {
			more = " or more"
		}
		return fmt.Sprintf("The directory answers, accepts the account Krino looks people up with, and %d%s people were found where you said they are.", n, more), nil
	}
	return "", errors.New("that is not a kind of provider Krino knows")
}

// uiField is one thing the page asks for when a provider is added.
type uiField struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Hint   string `json:"hint,omitempty"`
	Secret bool   `json:"secret,omitempty"`
	Long   bool   `json:"long,omitempty"`
	// More puts the field with the ones most people leave alone.
	More bool `json:"more,omitempty"`
}

// uiProviderType is one choice in "what do your people sign in with".
type uiProviderType struct {
	Type   string    `json:"type"`
	Label  string    `json:"label"`
	Kind   string    `json:"kind"`
	About  string    `json:"about"`
	Fields []uiField `json:"fields"`
}

var (
	fClient = uiField{Name: "client_id", Label: "Client ID", Hint: "The provider gives this when you register Krino with it"}
	fSecret = uiField{Name: "client_secret", Label: "Client secret", Hint: "Kept in a file only Krino can read. Leave empty to keep the one already saved", Secret: true}
	fCA     = uiField{Name: "ca", Label: "Certificate authority", Hint: "Only if the provider's certificate comes from a private authority: paste it, from BEGIN CERTIFICATE to END CERTIFICATE", Long: true, More: true}
	fClaim  = uiField{Name: "groups_claim", Label: "Where groups are listed", Hint: "The claim that lists a person's groups. Usually groups", More: true}
	fScopes = uiField{Name: "scopes", Label: "Extra scopes", Hint: "Separated by spaces, for a provider that sends groups only when asked, such as groups", More: true}
	fMeta   = uiField{Name: "metadata", Label: "Provider metadata", Hint: "Paste the provider's metadata XML, or give the https address it is published at", Long: true}
	fGAttr  = uiField{Name: "groups_attribute", Label: "Where groups are listed", Hint: "The attribute that lists a person's groups. The usual names are tried when this is empty", More: true}
	fEAttr  = uiField{Name: "email_attribute", Label: "Where the email address is", Hint: "The usual names are tried when this is empty", More: true}

	ldapFields = []uiField{
		{Name: "url", Label: "Directory address", Hint: "For example ldaps://directory.example.com"},
		{Name: "user_base", Label: "Where people are", Hint: "For example ou=people,dc=example,dc=com"},
		{Name: "bind_dn", Label: "Account Krino looks people up with", Hint: "Its full name in the directory; in Active Directory, krino@example.com works too. It needs only to read people and groups"},
		{Name: "bind_password", Label: "That account's password", Hint: "Kept in a file only Krino can read. Leave empty to keep the one already saved", Secret: true},
		{Name: "start_tls", Label: "Encrypt an ldap:// connection", Hint: "Type yes for a directory reached as ldap:// that supports StartTLS. Not needed for ldaps://", More: true},
		{Name: "user_filter", Label: "How a person is found", Hint: "A search with %s where the name they typed goes", More: true},
		{Name: "group_base", Label: "Where groups are", Hint: "Leave empty to look in the whole domain", More: true},
		{Name: "group_filter", Label: "How a person's groups are found", Hint: "Only where people's entries do not list their groups. %s is the person's entry. For Active Directory, leave empty: groups inside groups are followed", More: true},
		fCA,
	}

	uiProviderTypes = []uiProviderType{
		{Type: "entra", Label: "Microsoft Entra ID (Azure)", Kind: access.KindOIDC, About: "People sign in with their Microsoft work account.",
			Fields: []uiField{{Name: "tenant", Label: "Directory (tenant) ID"}, fClient, fSecret, fClaim, fScopes}},
		{Type: "google", Label: "Google and Google Workspace", Kind: access.KindOIDC, About: "People sign in with their Google account. Google sends no groups, so give roles by email domain or by person.",
			Fields: []uiField{fClient, fSecret}},
		{Type: "aws", Label: "AWS IAM Identity Center", Kind: access.KindSAML, About: "People sign in through AWS. Add Krino there as a custom SAML 2.0 application.",
			Fields: []uiField{fMeta, fGAttr, fEAttr}},
		{Type: "cognito", Label: "Amazon Cognito", Kind: access.KindOIDC, About: "People sign in through a Cognito user pool.",
			Fields: []uiField{{Name: "region", Label: "AWS region", Hint: "For example eu-west-1"}, {Name: "user_pool", Label: "User pool ID"}, fClient, fSecret, fClaim}},
		{Type: "okta", Label: "Okta", Kind: access.KindOIDC, About: "People sign in through Okta.",
			Fields: []uiField{{Name: "okta_domain", Label: "Okta domain", Hint: "For example example.okta.com"}, fClient, fSecret, fClaim, fScopes}},
		{Type: "keycloak", Label: "Keycloak or Red Hat build of Keycloak", Kind: access.KindOIDC, About: "People sign in through a Keycloak realm.",
			Fields: []uiField{{Name: "issuer", Label: "Realm address", Hint: "For example https://sso.example.com/realms/corp"}, fClient, fSecret, fClaim, fScopes, fCA}},
		{Type: "active-directory", Label: "Microsoft Active Directory", Kind: access.KindLDAP, About: "People type their Windows name and password on Krino's sign-in page. The directory checks it; Krino does not keep it.",
			Fields: ldapFields},
		{Type: "ldap", Label: "Another LDAP directory", Kind: access.KindLDAP, About: "FreeIPA, Red Hat Directory Server, OpenLDAP and others. People type their directory name and password on Krino's sign-in page.",
			Fields: ldapFields},
		{Type: "oidc", Label: "Another OpenID Connect provider", Kind: access.KindOIDC, About: "Any provider that speaks OpenID Connect.",
			Fields: []uiField{{Name: "issuer", Label: "Issuer address", Hint: "Exactly as the provider gives it"}, fClient, fSecret, fClaim, fScopes, fCA}},
		{Type: "saml", Label: "Another SAML 2.0 provider", Kind: access.KindSAML, About: "Any provider that speaks SAML 2.0, such as ADFS or Ping.",
			Fields: []uiField{fMeta, fGAttr, fEAttr}},
	}
)

// keep saves something typed into the page in a file only the account
// Krino runs as can read, and returns where.
func (s *uiServer) keep(name, value string) (string, error) {
	dir, err := filepath.Abs(filepath.Join(s.opt.dir, "secrets"))
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, filepath.Base(name))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return path, fileguard.Replace(path, func(w io.Writer) error { _, err := io.WriteString(w, value); return err })
}

// uiRule is one line of "who gets which role" on a provider.
type uiRule struct {
	Kind  string `json:"kind"` // group, person, domain or everyone
	Value string `json:"value"`
	Role  string `json:"role"`
}

func rulesOf(p access.Provider) []uiRule {
	out := []uiRule{}
	add := func(kind string, m map[string]access.Role) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, uiRule{kind, k, string(m[k])})
		}
	}
	add("group", p.Groups)
	add("person", p.People)
	add("domain", p.Domains)
	if p.Everyone != "" {
		out = append(out, uiRule{"everyone", "", string(p.Everyone)})
	}
	return out
}

// providerList is the identity providers as the Administration page shows
// them: what is set up, whether it works, and what could be added.
func (s *uiServer) providerList(w http.ResponseWriter, r *http.Request) {
	type view struct {
		Name     string            `json:"name"`
		Type     string            `json:"type"`
		Kind     string            `json:"kind"`
		Label    string            `json:"label"`
		Fields   map[string]string `json:"fields"`
		Rules    []uiRule          `json:"rules"`
		Register string            `json:"register"`
		Broken   string            `json:"broken,omitempty"`
		// Warning is something to see to before it stops people signing in.
		Warning string `json:"warning,omitempty"`
		// Reach counts the ways somebody could get a role through it.
		Reach int `json:"reach"`
	}
	set := s.provs()
	groups, _ := s.acc.Groups()
	out := struct {
		Providers []view            `json:"providers"`
		Types     []uiProviderType  `json:"types"`
		Roles     []access.RoleInfo `json:"roles"`
		Locked    bool              `json:"locked"`
		Shared    bool              `json:"shared"`
	}{Providers: []view{}, Types: uiProviderTypes, Locked: s.opt.lockProviders, Shared: s.shared}
	out.Roles, _ = s.acc.RoleList()
	for _, p := range set.list {
		v := view{Name: p.Name, Kind: p.Kind, Label: p.Label, Rules: rulesOf(p), Register: register(p, s.base), Broken: set.broken[p.Name], Reach: len(rulesOf(p))}
		for _, g := range groups {
			for _, src := range g.Sources {
				if src.Provider == p.Name && len(g.Roles) > 0 {
					v.Reach++
				}
			}
		}
		// What was typed is shown again, except secrets, which are only
		// ever said to be saved.
		v.Type = map[string]string{access.KindOIDC: "oidc", access.KindSAML: "saml", access.KindLDAP: "ldap"}[p.Kind]
		v.Fields = map[string]string{"issuer": p.Issuer, "client_id": p.ClientID, "groups_claim": p.GroupsClaim, "scopes": strings.Join(p.Scopes, " "),
			"groups_attribute": p.GroupsAttribute, "email_attribute": p.EmailAttribute, "url": p.URL, "user_base": p.UserBase, "bind_dn": p.BindDN,
			"user_filter": p.UserFilter, "group_base": p.GroupBase, "group_filter": p.GroupFilter}
		if p.StartTLS {
			v.Fields["start_tls"] = "yes"
		}
		if p.Kind == access.KindSAML {
			v.Fields["metadata_saved"] = p.IDPEntity
			// A statement signed with a certificate past its end date is
			// not believed, so the date is said before it comes.
			if c := set.saml[p.Name]; c != nil {
				switch end := c.Expires(); {
				case time.Now().After(end):
					v.Warning = "Its signing certificate ran out on " + end.Format("2 January 2006") + ", so nobody can sign in through it. Renew it at the provider, then press Change and give the provider's new metadata."
				case time.Until(end) < 30*24*time.Hour:
					v.Warning = "Its signing certificate runs out on " + end.Format("2 January 2006") + ". Renew it at the provider before then, then press Change and give the provider's new metadata."
				}
			}
		}
		out.Providers = append(out.Providers, v)
	}
	s.reply(w, http.StatusOK, out)
}

// putProvider adds an identity provider from the page, or changes one. It
// is in use as soon as it is saved.
func (s *uiServer) putProvider(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string            `json:"name"`
		Type   string            `json:"type"`
		Label  string            `json:"label"`
		Fields map[string]string `json:"fields"`
		Rules  []uiRule          `json:"rules"`
	}
	if err := decodeStrict(http.MaxBytesReader(w, r.Body, 1<<20), &in); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read that request.")
		return
	}
	bad := func(err error) {
		s.note(r, "set up an identity provider", in.Name, "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
	}
	if s.opt.lockProviders {
		s.refuse(w, http.StatusConflict, "This console was started so that identity providers are set up only from the command line, with krino ui provider add.")
		return
	}
	if !s.shared {
		s.refuse(w, http.StatusConflict, "Add the first administrator first, so that somebody can still sign in if the provider does not work: krino ui user add NAME --role admin")
		return
	}
	f := func(k string) string { return strings.TrimSpace(in.Fields[k]) }
	p := access.Provider{Name: strings.TrimSpace(in.Name), Label: strings.TrimSpace(in.Label), Issuer: f("issuer"), ClientID: f("client_id"), GroupsClaim: f("groups_claim"),
		Scopes: strings.Fields(f("scopes")), GroupsAttribute: f("groups_attribute"), EmailAttribute: f("email_attribute"), URL: f("url"), UserBase: f("user_base"),
		BindDN: f("bind_dn"), UserFilter: f("user_filter"), GroupBase: f("group_base"), GroupFilter: f("group_filter"),
		StartTLS: strings.HasPrefix(strings.ToLower(f("start_tls")), "y") || f("start_tls") == "true"}
	if err := providerPreset(in.Type, in.Fields, &p); err != nil {
		bad(err)
		return
	}
	// A provider being changed keeps the secret and certificates it has
	// unless new ones are given.
	var old *access.Provider
	for _, have := range s.provs().list {
		if have.Name == p.Name && have.Kind == p.Kind {
			old = &have
		}
	}
	if old != nil {
		p.ClientSecret, p.BindPassword, p.CAFile = old.ClientSecret, old.BindPassword, old.CAFile
		p.IDPEntity, p.SSOURL, p.IDPCerts = old.IDPEntity, old.SSOURL, old.IDPCerts
	}
	for _, rule := range in.Rules {
		role, value := access.Role(rule.Role), strings.TrimSpace(rule.Value)
		put := func(m *map[string]access.Role) {
			if *m == nil {
				*m = map[string]access.Role{}
			}
			(*m)[value] = role
		}
		switch {
		case rule.Kind == "everyone":
			p.Everyone = role
		case value == "":
		case rule.Kind == "group":
			put(&p.Groups)
		case rule.Kind == "person":
			put(&p.People)
		case rule.Kind == "domain":
			put(&p.Domains)
		default:
			bad(errors.New("a rule is for a group, a person, a domain, or everyone"))
			return
		}
	}
	// Nobody hands out through a provider what they do not hold. Whoever
	// decides where a provider's answers come from decides who is in its
	// groups, so changing one takes holding everything anybody gets
	// through it, before and after.
	beyond := !who(r).Allowed.Covers(s.through(p))
	for _, have := range s.provs().list {
		beyond = beyond || have.Name == p.Name && !who(r).Allowed.Covers(s.through(have))
	}
	if beyond {
		s.note(r, "set up an identity provider", p.Name, "refused", errBeyond.Error())
		s.refuse(w, http.StatusForbidden, upperInitial(errBeyond.Error())+".")
		return
	}
	if !uiConnName.MatchString(p.Name) {
		bad(errors.New("give the provider a short name of your own: lowercase letters, digits and dashes"))
		return
	}
	var err error
	for field, into := range map[string]*string{"client_secret": &p.ClientSecret, "bind_password": &p.BindPassword} {
		if v := in.Fields[field]; strings.TrimSpace(v) != "" {
			var path string
			if path, err = s.keep(p.Name+"-"+field, strings.TrimSpace(v)); err != nil {
				bad(err)
				return
			}
			*into = "file:" + path
		}
	}
	if ca := strings.TrimSpace(in.Fields["ca"]); ca != "" {
		if err := checkPEM(ca); err != nil {
			bad(err)
			return
		}
		if p.CAFile, err = s.keep(p.Name+"-ca.pem", ca+"\n"); err != nil {
			bad(err)
			return
		}
	}
	if md := strings.TrimSpace(in.Fields["metadata"]); md != "" && p.Kind == access.KindSAML {
		var got access.IDPMetadata
		if strings.HasPrefix(md, "<") {
			got, err = access.ParseIDPMetadata([]byte(md))
		} else if strings.HasPrefix(md, "https://") || strings.HasPrefix(md, "http://") {
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			got, err = access.ReadIDPMetadata(ctx, md, p.CAFile)
			cancel()
		} else {
			err = errors.New("the provider's metadata is pasted as XML, or given as the https address it is published at")
		}
		if err != nil {
			bad(err)
			return
		}
		p.IDPEntity, p.SSOURL, p.IDPCerts = got.Entity, got.SSOURL, got.Certs
	}
	// Who can sign in is not changed unless the record of who changed it
	// can be written.
	if !s.note(r, "set up an identity provider", p.Name, "ok", in.Type) {
		s.refuse(w, http.StatusInternalServerError, "Krino could not write its record of who did what, so it changed nothing.")
		return
	}
	if err := s.acc.PutProvider(p); err != nil {
		bad(err)
		return
	}
	if err := s.loadProviders(); err != nil {
		bad(err)
		return
	}
	out := map[string]string{"name": p.Name, "register": register(p, s.base)}
	if why := s.provs().broken[p.Name]; why != "" {
		out["broken"] = why
	}
	s.reply(w, http.StatusOK, out)
}

// through is everything somebody could come to hold by way of a provider:
// what its own rules give, and what every group that follows one of its
// groups gives.
func (s *uiServer) through(p access.Provider) access.Allowed {
	all := access.Group{Roles: p.Roles()}
	groups, _ := s.acc.Groups()
	for _, g := range groups {
		for _, src := range g.Sources {
			if src.Provider == p.Name {
				all.Roles, all.Extra = append(all.Roles, g.Roles...), append(all.Extra, g.Extra...)
				break
			}
		}
	}
	return s.acc.GroupGrant(all)
}

func checkPEM(text string) error {
	rest, n := []byte(text), 0
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return errors.New("the certificate authority is one or more certificates in PEM form, and nothing else: not a key")
		}
		n++
	}
	if n == 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return errors.New("the certificate authority is pasted in PEM form: the lines from BEGIN CERTIFICATE to END CERTIFICATE")
	}
	return nil
}

func (s *uiServer) checkProviderNow(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	for _, p := range s.provs().list {
		if p.Name != name {
			continue
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		said, err := providerCheck(ctx, p)
		cancel()
		out := map[string]any{"ok": err == nil, "said": said}
		outcome := "ok"
		if err != nil {
			outcome, out["said"] = "failed", upperInitial(err.Error())+"."
		}
		s.note(r, "checked an identity provider", name, outcome, "")
		s.reply(w, http.StatusOK, out)
		return
	}
	s.refuse(w, http.StatusNotFound, "That identity provider is not here.")
}

func (s *uiServer) removeProvider(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.opt.lockProviders {
		s.refuse(w, http.StatusConflict, "This console was started so that identity providers are set up only from the command line.")
		return
	}
	for _, have := range s.provs().list {
		if have.Name == name && !who(r).Allowed.Covers(s.through(have)) {
			s.note(r, "removed an identity provider", name, "refused", errBeyond.Error())
			s.refuse(w, http.StatusForbidden, upperInitial(errBeyond.Error())+".")
			return
		}
	}
	if !s.note(r, "removed an identity provider", name, "ok", "") {
		s.refuse(w, http.StatusInternalServerError, "Krino could not write its record of who did what, so it changed nothing.")
		return
	}
	if err := s.acc.RemoveProvider(name); err != nil {
		s.note(r, "removed an identity provider", name, "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	// Everyone it vouched for is signed out on their next request, since
	// nothing gives them a role any more.
	_ = s.loadProviders()
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// settings is the sign-in settings, and what the console is running as.
func (s *uiServer) settings(w http.ResponseWriter, _ *http.Request) {
	about := [][2]string{{"People open it at", s.base}, {"Scans and fixes run as", s.user + ", on the machine Krino runs on"}, {"Kept in", s.opt.dir}}
	if why := s.cannotFix(); why != "" {
		about = append(about, [2]string{"Fixes", why})
	} else {
		about = append(about, [2]string{"Fixes", "Ansible and Podman are installed, so fixes can be run from here"})
	}
	if s.opt.client != nil {
		about = append(about, [2]string{"AI model", s.opt.client.Describe().Model})
	} else {
		about = append(about, [2]string{"AI model", "None connected. Krino decides everything without one"})
	}
	s.reply(w, http.StatusOK, map[string]any{"settings": s.acc.Settings(), "about": about, "shared": s.shared, "synced": s.sync.when()})
}

func (s *uiServer) putSettings(w http.ResponseWriter, r *http.Request) {
	var in access.Settings
	if !s.read(w, r, &in) {
		return
	}
	if !s.shared {
		s.refuse(w, http.StatusConflict, "These settings are about signing in, and nobody signs in to a console started for one person.")
		return
	}
	if err := s.acc.SetSettings(in); err != nil {
		s.note(r, "changed the sign-in settings", "", "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	s.applySettings()
	now := s.acc.Settings()
	s.note(r, "changed the sign-in settings", "", "ok", fmt.Sprintf("signed out after %d minutes unused or %d hours; shortest password %d; locked after %d wrong passwords; directory groups checked every %d minutes",
		now.IdleMinutes, now.SessionHours, now.MinPassword, now.WrongTries, now.SyncMinutes))
	s.reply(w, http.StatusOK, map[string]any{"settings": s.acc.Settings()})
}

// uiSync is what was last learned from the providers about their groups.
type uiSync struct {
	mu sync.Mutex
	at time.Time
	// directory is each directory's groups as last listed, and failed why
	// one could not be asked.
	directory map[string][]access.DirectoryGroup
	failed    map[string]string
	// more names the directories that have more groups than were listed.
	more map[string]bool
	// seen are the groups a provider that cannot be asked for a list has
	// sent for people who signed in.
	seen map[string]map[string]bool
}

func (u *uiSync) when() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.at.IsZero() {
		return ""
	}
	return u.at.UTC().Format(time.RFC3339)
}

// saw remembers the groups a provider sent for someone, so they can be
// offered when a group here is set to follow one.
func (u *uiSync) saw(provider string, groups []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.seen == nil {
		u.seen = map[string]map[string]bool{}
	}
	if u.seen[provider] == nil {
		u.seen[provider] = map[string]bool{}
	}
	for _, g := range groups {
		if len(u.seen[provider]) < 2000 {
			u.seen[provider][g] = true
		}
	}
}

// keepInStep checks the directories again on a schedule, for as long as
// the console runs.
func (s *uiServer) keepInStep(ctx context.Context) {
	if !s.shared {
		return
	}
	s.syncGroups(ctx)
	for {
		wait := time.Duration(s.acc.Settings().SyncMinutes) * time.Minute
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
			s.syncGroups(ctx)
		}
	}
}

// syncGroups brings what Krino knows about directory groups up to date:
// which groups there are and who is in them, and, for everyone signed in
// through a directory, the groups they are in now. Someone the directory
// no longer has is signed out. It returns how many people's groups changed
// and how many were signed out.
func (s *uiServer) syncGroups(ctx context.Context) (changed, gone int) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	listed, failed, more := map[string][]access.DirectoryGroup{}, map[string]string{}, map[string]bool{}
	for _, dir := range s.provs().ldap {
		groups, rest, err := dir.Groups(ctx)
		if err != nil {
			failed[dir.Name()] = upperInitial(err.Error())
			fmt.Fprintf(s.log, "group sync with %q: %v\n", dir.Name(), err)
			// A directory that cannot be asked changes nothing: people
			// keep what they had until it answers again.
			continue
		}
		listed[dir.Name()], more[dir.Name()] = groups, rest
		// Someone signed in on two browsers is one person: asked about
		// once, counted once, and on record once.
		type answer struct {
			id      access.Identity
			found   bool
			err     error
			changed bool
		}
		asked := map[string]*answer{}
		for _, held := range s.sessions.From(dir.Name()) {
			a, again := asked[held.Name]
			if !again {
				a = &answer{}
				a.id, a.found, a.err = dir.Lookup(ctx, held.Name)
				asked[held.Name] = a
			}
			switch {
			case a.err != nil:
				// Not being able to ask about someone is not the same
				// as being told they have gone.
			case !a.found:
				s.sessions.Drop(held.Key)
				if !again {
					gone++
					_ = s.activity.Record(access.Event{Who: held.Name, Role: held.Label, Action: "signed out by group sync", Outcome: "ok", Detail: "no longer in " + dir.Name() + ", or turned off there"})
				}
			default:
				before, after := append([]string(nil), held.Groups...), append([]string(nil), a.id.Groups...)
				sort.Strings(before)
				sort.Strings(after)
				if strings.Join(before, "\x00") != strings.Join(after, "\x00") && !a.changed {
					a.changed = true
					changed++
					_ = s.activity.Record(access.Event{Who: held.Name, Action: "groups changed by group sync", Outcome: "ok", Detail: "in " + dir.Name()})
				}
				s.sessions.Renew(held.Key, a.id.Display, a.id.Groups, a.id.Email)
			}
		}
	}
	s.sync.mu.Lock()
	s.sync.at, s.sync.directory, s.sync.failed, s.sync.more = time.Now(), listed, failed, more
	s.sync.mu.Unlock()
	return changed, gone
}

func (s *uiServer) syncNow(w http.ResponseWriter, r *http.Request) {
	changed, gone := s.syncGroups(r.Context())
	s.note(r, "synced groups", "", "ok", fmt.Sprintf("groups changed for %d, signed out %d", changed, gone))
	s.reply(w, http.StatusOK, map[string]any{"changed": changed, "signed_out": gone, "synced": s.sync.when()})
}

// groups lists the groups, the provider groups each could follow, and what
// was last learned about them.
func (s *uiServer) groups(w http.ResponseWriter, r *http.Request) {
	type known struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		About   string   `json:"about,omitempty"`
		Count   int      `json:"count"`
		AtLeast bool     `json:"at_least,omitempty"`
		Members []string `json:"members"`
	}
	type source struct {
		Name string `json:"name"`
		// Label is what the sign-in page calls the provider.
		Label string `json:"label"`
		Kind  string `json:"kind"`
		// Listed says the provider can be asked for its groups; otherwise
		// the groups offered are those it has sent for people signing in.
		Listed bool   `json:"listed"`
		Failed string `json:"failed,omitempty"`
		// More says the directory has more groups than are listed here.
		More   bool    `json:"more,omitempty"`
		Groups []known `json:"groups"`
	}
	type view struct {
		access.Group
		// Can is everything the group gives, and Locked says it gives
		// something the person asking does not hold.
		Can    []access.Permission `json:"can"`
		Locked bool                `json:"locked"`
	}
	sess := who(r)
	out := struct {
		Groups   []view   `json:"groups"`
		Sources  []source `json:"sources"`
		Accounts []string `json:"accounts"`
		Synced   string   `json:"synced"`
		Minutes  int      `json:"minutes"`
	}{Groups: []view{}, Sources: []source{}, Accounts: []string{}, Synced: s.sync.when(), Minutes: s.acc.Settings().SyncMinutes}
	all, err := s.acc.Groups()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The groups could not be read.")
		return
	}
	for _, g := range all {
		held := s.acc.GroupGrant(g)
		out.Groups = append(out.Groups, view{Group: g, Can: held.List(), Locked: !sess.Allowed.Covers(held)})
	}
	accounts, _ := s.acc.Accounts()
	for _, a := range accounts {
		out.Accounts = append(out.Accounts, a.Name)
	}
	s.sync.mu.Lock()
	for _, p := range s.provs().list {
		src := source{Name: p.Name, Label: p.Title(), Kind: p.Kind, Listed: p.Kind == access.KindLDAP, Failed: s.sync.failed[p.Name], More: s.sync.more[p.Name], Groups: []known{}}
		if src.Listed {
			for _, g := range s.sync.directory[p.Name] {
				src.Groups = append(src.Groups, known{ID: g.ID, Name: g.Name, About: g.About, Count: g.Count, AtLeast: g.AtLeast, Members: g.Members})
			}
		} else {
			for g := range s.sync.seen[p.Name] {
				src.Groups = append(src.Groups, known{ID: g, Name: g, Members: []string{}})
			}
			sort.Slice(src.Groups, func(i, j int) bool { return src.Groups[i].Name < src.Groups[j].Name })
		}
		out.Sources = append(out.Sources, src)
	}
	s.sync.mu.Unlock()
	s.reply(w, http.StatusOK, out)
}

// putGroup makes a group, or changes one. What a group gives, and who is
// in it, both come under the rule that nobody hands out more than they
// hold: to change a group at all, a person must hold everything it gives,
// before and after.
func (s *uiServer) putGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string          `json:"name"`
		Label   string          `json:"label"`
		Summary string          `json:"summary"`
		Roles   []string        `json:"roles"`
		Extra   []string        `json:"also_allowed"`
		Members []string        `json:"members"`
		Sources []access.Source `json:"synced_from"`
	}
	if !s.read(w, r, &in) {
		return
	}
	existing := r.PathValue("name")
	g := access.Group{Name: strings.TrimSpace(in.Name), Label: in.Label, Summary: in.Summary, Extra: permissions(in.Extra), Members: in.Members, Sources: in.Sources}
	for _, role := range in.Roles {
		g.Roles = append(g.Roles, access.Role(role))
	}
	what := "made a group"
	if existing != "" {
		g.Name, what = existing, "changed a group"
	}
	beyond := !who(r).Allowed.Covers(s.acc.GroupGrant(g))
	if all, err := s.acc.Groups(); err == nil && existing != "" {
		for _, old := range all {
			beyond = beyond || old.Name == existing && !who(r).Allowed.Covers(s.acc.GroupGrant(old))
		}
	}
	var err error
	if beyond {
		err = errBeyond
	} else {
		err = s.acc.PutGroup(g, existing != "")
	}
	if err != nil {
		outcome, status := "failed", http.StatusBadRequest
		if errors.Is(err, errBeyond) {
			outcome, status = "refused", http.StatusForbidden
		}
		s.note(r, what, g.Name, outcome, err.Error())
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	gives := strings.Join(append(append([]string{}, in.Roles...), in.Extra...), ", ")
	if gives == "" {
		gives = "nothing yet"
	}
	detail := fmt.Sprintf("gives %s; put in by hand: %d; provider groups followed: %d", gives, len(g.Members), len(g.Sources))
	s.note(r, what, g.Name, "ok", detail)
	s.reply(w, http.StatusOK, map[string]string{"name": g.Name})
}

func (s *uiServer) removeGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var err error
	if all, lerr := s.acc.Groups(); lerr == nil {
		for _, old := range all {
			if old.Name == name && !who(r).Allowed.Covers(s.acc.GroupGrant(old)) {
				err = errBeyond
			}
		}
	}
	if err == nil {
		err = s.acc.RemoveGroup(name)
	}
	if err != nil {
		outcome, status := "failed", http.StatusBadRequest
		if errors.Is(err, errBeyond) {
			outcome, status = "refused", http.StatusForbidden
		}
		s.note(r, "removed a group", name, outcome, err.Error())
		s.refuse(w, status, upperInitial(err.Error())+".")
		return
	}
	s.note(r, "removed a group", name, "ok", "")
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// certificateFile reads a PEM certificate file into the form a provider's
// settings keep it in.
func certificateFile(path string) (string, error) {
	raw, err := fileguard.Read(path, 1<<20, false)
	if err != nil {
		return "", fmt.Errorf("%s could not be read: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s is not a PEM certificate", path)
	}
	return base64.StdEncoding.EncodeToString(block.Bytes), nil
}
