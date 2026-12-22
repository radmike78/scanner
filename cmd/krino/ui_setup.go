package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/access"
)

// Who may sign in is set up from the command line by whoever runs the
// console: the first administrator, and the identity providers. Roles and
// people can be managed here too, or from the People page.
//
// The command line is not held to what a signed-in person may do. Whoever
// can run it already owns the account the console runs as.

func uiStore(dir string) (*access.Store, string, error) {
	dir, err := uiDir(dir)
	if err != nil {
		return nil, "", err
	}
	return &access.Store{Path: filepath.Join(dir, uiAccessFile)}, dir, nil
}

// leading takes the words before the first option.
func leading(args []string) (words, rest []string) {
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		words, args = append(words, args[0]), args[1:]
	}
	return words, args
}

func roleLabel(st *access.Store, role access.Role) string {
	all, _ := st.RoleList()
	for _, r := range all {
		if r.Name == role {
			return r.Label
		}
	}
	return string(role)
}

const uiUserUsage = `usage: krino ui user add NAME --role ROLE [--password-file FILE]
       krino ui user list
       krino ui user role NAME ROLE
       krino ui user allow NAME PERMISSION...      give one person more than their role
       krino ui user disallow NAME PERMISSION...
       krino ui user password NAME [--password-file FILE]
       krino ui user disable|enable|remove NAME

ROLE is admin, user, auditor, or a role you have made (krino ui role list).
PERMISSION is one of those krino ui permissions lists.`

func uiUserCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(uiUserUsage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("ui user "+verb, flag.ContinueOnError)
	dir := fs.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	role := fs.String("role", "", "admin, user, auditor, or a role you have made")
	pwFile := fs.String("password-file", "", "a file only you can read that holds the password; without it Krino makes one up for the person to replace")
	names, rest := leading(args[1:])
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(uiUserUsage)
	}
	st, at, err := uiStore(*dir)
	if err != nil {
		return err
	}
	// password is the one given in a file, or one Krino makes up. A
	// made-up one has to be replaced by the person at first sign-in.
	password := func() (string, bool, error) {
		if *pwFile == "" {
			return access.TemporaryPassword(), true, nil
		}
		path, err := filepath.Abs(*pwFile)
		if err != nil {
			return "", false, err
		}
		raw, err := privatefile.Read(path, 4096)
		if err != nil {
			return "", false, fmt.Errorf("%s must be a file that only you can read", *pwFile)
		}
		return strings.TrimRight(string(raw), "\r\n"), false, nil
	}
	one := func() (string, error) {
		if len(names) != 1 {
			return "", errors.New(uiUserUsage)
		}
		return access.CleanName(names[0])
	}
	switch verb {
	case "list":
		all, err := st.Accounts()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Println("No accounts yet. The console is for whoever starts it, on that machine only.\nAdd the first: krino ui user add NAME --role admin")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tROLE\tALSO ALLOWED\tSTATE")
		for _, a := range all {
			state := "can sign in"
			switch {
			case a.Disabled:
				state = "stopped"
			case a.MustChange:
				state = "has not signed in yet"
			}
			var extra []string
			for _, p := range a.Extra {
				extra = append(extra, string(p))
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, roleLabel(st, a.Role), strings.Join(extra, ","), state)
		}
		return tw.Flush()
	case "add":
		name, err := one()
		if err != nil {
			return err
		}
		if *role == "" {
			return errors.New("say what they may do: --role admin, --role user, --role auditor, or a role you have made")
		}
		pw, made, err := password()
		if err != nil {
			return err
		}
		if err := st.Add(name, access.Role(*role), pw, made); err != nil {
			return err
		}
		fmt.Printf("Added %s as %s.\n", name, roleLabel(st, access.Role(*role)))
		if made {
			fmt.Printf("\n  Password for their first sign-in: %s\n\nPass it on privately. They choose their own the first time they sign in. It is not shown again.\n", pw)
		}
		fmt.Printf("\nAccounts are kept in %s, readable only by you.\nIf the console is running, restart it once so that it asks people to sign in.\n", filepath.Join(at, uiAccessFile))
		return nil
	case "role":
		if len(names) != 2 {
			return errors.New(uiUserUsage)
		}
		name, err := access.CleanName(names[0])
		if err != nil {
			return err
		}
		if err := st.SetRole(name, access.Role(names[1])); err != nil {
			return err
		}
		fmt.Printf("%s is now %s. It applies the next time they do anything.\n", name, roleLabel(st, access.Role(names[1])))
		return nil
	case "allow", "disallow":
		if len(names) < 2 {
			return errors.New(uiUserUsage)
		}
		name, err := access.CleanName(names[0])
		if err != nil {
			return err
		}
		a, ok, err := st.Find(name)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("there is no account called %q", name)
		}
		held := access.Allowed{}
		for _, p := range a.Extra {
			held[p] = true
		}
		for _, p := range names[1:] {
			if !access.Permission(p).Valid() {
				return fmt.Errorf("%q is not a permission (krino ui permissions lists them)", p)
			}
			held[access.Permission(p)] = verb == "allow"
		}
		if err := st.SetExtra(name, held.List()); err != nil {
			return err
		}
		now, _, _ := st.Find(name)
		fmt.Printf("%s is %s", name, roleLabel(st, now.Role))
		if len(now.Extra) > 0 {
			var extra []string
			for _, p := range now.Extra {
				extra = append(extra, p.Label())
			}
			fmt.Printf(", and may also: %s", strings.Join(extra, "; "))
		}
		fmt.Println(". It applies the next time they do anything.")
		return nil
	case "password":
		name, err := one()
		if err != nil {
			return err
		}
		pw, made, err := password()
		if err != nil {
			return err
		}
		if err := st.SetPassword(name, pw, made); err != nil {
			return err
		}
		fmt.Printf("The password for %s is replaced.\n", name)
		if made {
			fmt.Printf("\n  Password for their next sign-in: %s\n\nPass it on privately. They choose their own when they sign in. It is not shown again.\n", pw)
		}
		return nil
	case "disable", "enable":
		name, err := one()
		if err != nil {
			return err
		}
		if err := st.SetDisabled(name, verb == "disable"); err != nil {
			return err
		}
		if verb == "disable" {
			fmt.Printf("%s can no longer sign in, and is signed out the next time they do anything.\n", name)
		} else {
			fmt.Printf("%s can sign in again.\n", name)
		}
		return nil
	case "remove":
		name, err := one()
		if err != nil {
			return err
		}
		if err := st.Remove(name); err != nil {
			return err
		}
		fmt.Printf("Removed %s. They are signed out the next time they do anything.\n", name)
		return nil
	}
	return errors.New(uiUserUsage)
}

func uiPermissionsCmd() error {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PERMISSION\tWHAT IT ALLOWS\tADMIN\tUSER\tAUDITOR")
	st := &access.Store{Path: filepath.Join(os.TempDir(), "krino-no-such-file")}
	mark := func(role access.Role, p access.Permission) string {
		all, _ := st.RoleList()
		for _, r := range all {
			if r.Name == role {
				for _, have := range r.Permissions {
					if have == p {
						return "yes"
					}
				}
			}
		}
		return "-"
	}
	for _, p := range access.Permissions {
		what := p.Label()
		if p.Changes() {
			what += " (changes things)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p, what, mark(access.Admin, p), mark(access.User, p), mark(access.Auditor, p))
	}
	return tw.Flush()
}

const uiRoleUsage = `usage: krino ui role add NAME --allow PERMISSION[,PERMISSION...] [--label TEXT] [--about TEXT]
       krino ui role change NAME --allow PERMISSION[,PERMISSION...] [--label TEXT] [--about TEXT]
       krino ui role list
       krino ui role remove NAME

A role is a set of permissions with a name. krino ui permissions lists them.`

func uiRoleCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(uiRoleUsage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("ui role "+verb, flag.ContinueOnError)
	dir := fs.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	allow := fs.String("allow", "", "what the role allows: permissions separated by commas")
	label := fs.String("label", "", "what a page calls the role")
	about := fs.String("about", "", "a sentence on what the role is for")
	names, rest := leading(args[1:])
	if err := fs.Parse(rest); err != nil {
		return err
	}
	st, _, err := uiStore(*dir)
	if err != nil {
		return err
	}
	switch verb {
	case "list":
		all, err := st.RoleList()
		if err != nil {
			return err
		}
		for _, r := range all {
			kind := "made here"
			if r.BuiltIn {
				kind = "built in"
			}
			var can []string
			for _, p := range r.Permissions {
				can = append(can, string(p))
			}
			fmt.Printf("%s (%s, %s)\n  %s\n\n", r.Name, r.Label, kind, strings.Join(can, ", "))
		}
		return nil
	case "add", "change":
		if len(names) != 1 || *allow == "" {
			return errors.New(uiRoleUsage)
		}
		var can []access.Permission
		for _, p := range strings.FieldsFunc(*allow, func(r rune) bool { return r == ',' || r == ' ' }) {
			can = append(can, access.Permission(p))
		}
		role := access.CustomRole{Name: access.Role(names[0]), Label: *label, Summary: *about, Permissions: can}
		if err := st.PutRole(role, verb == "change"); err != nil {
			return err
		}
		if verb == "change" {
			fmt.Printf("%s is changed. Everyone who has it is held to the new set the next time they do anything.\n", names[0])
		} else {
			fmt.Printf("Made the role %s. Give it to someone with: krino ui user role NAME %s\n", names[0], names[0])
		}
		return nil
	case "remove":
		if len(names) != 1 {
			return errors.New(uiRoleUsage)
		}
		if err := st.RemoveRole(access.Role(names[0])); err != nil {
			return err
		}
		fmt.Printf("Removed the role %s.\n", names[0])
		return nil
	}
	return errors.New(uiRoleUsage)
}

const uiProviderUsage = `usage: krino ui provider add NAME --type TYPE [options] --group GROUP=ROLE ...
       krino ui provider list
       krino ui provider show NAME [--public-url https://krino.example.com]
       krino ui provider check NAME
       krino ui provider remove NAME

TYPE says what kind of provider it is, and fills in what is usual for it:
  oidc              any OpenID Connect provider      --issuer --client-id [--client-secret REF]
  entra             Microsoft Entra ID (Azure AD)    --tenant ID --client-id [--client-secret REF]
  google            Google and Google Workspace      --client-id --client-secret REF
  cognito           Amazon Cognito                   --region R --user-pool ID --client-id [--client-secret REF]
  okta              Okta                             --okta-domain NAME.okta.com --client-id [--client-secret REF]
  keycloak          Keycloak, Red Hat build of       --issuer https://HOST/realms/REALM --client-id [--client-secret REF]
  saml              any SAML 2.0 provider            --metadata URL-or-FILE
  aws               AWS IAM Identity Center          --metadata URL-or-FILE
  ldap              any LDAP directory               --url ldaps://HOST --user-base DN [--bind-dn DN --bind-password REF]
  active-directory  Microsoft Active Directory       --url ldaps://HOST --user-base DN --bind-dn DN --bind-password REF

Who gets which role (any of these, repeatable; ROLE is admin, user, auditor or one you made):
  --group GROUP=ROLE      a group at the provider
  --person EMAIL=ROLE     one person
  --domain DOMAIN=ROLE    everyone with an address at a domain
  --everyone ROLE         everyone the provider vouches for

A secret (REF) is named by reference, env:NAME or file:/path, never given as a value.`

const uiGroupUsage = `usage: krino ui group add NAME --role ROLE[,ROLE...] [--allow PERMISSION,...] [--member NAME,...] [--follow PROVIDER=GROUP]... [--label TEXT] [--about TEXT]
       krino ui group change NAME (the same settings; what is not given is cleared)
       krino ui group list
       krino ui group remove NAME

A group gives its roles and permissions to everyone in it: the Krino accounts
named with --member, and everyone in a group at an identity provider named
with --follow, which can be given more than once.`

// followed collects --follow PROVIDER=GROUP. A group's name in a directory
// has commas and equals signs of its own, so each is given on its own.
type followed []access.Source

func (f *followed) String() string { return "" }
func (f *followed) Set(v string) error {
	provider, group, ok := strings.Cut(v, "=")
	if !ok || provider == "" || group == "" {
		return errors.New("write it as PROVIDER=GROUP, for example corp=platform-team")
	}
	*f = append(*f, access.Source{Provider: provider, Group: group})
	return nil
}

func uiGroupCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(uiGroupUsage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("ui group "+verb, flag.ContinueOnError)
	dir := fs.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	roles := fs.String("role", "", "the roles the group gives, separated by commas")
	allow := fs.String("allow", "", "permissions the group gives besides, separated by commas")
	members := fs.String("member", "", "Krino accounts in the group, separated by commas")
	label := fs.String("label", "", "what a page calls the group")
	about := fs.String("about", "", "a sentence on what the group is for")
	var follow followed
	fs.Var(&follow, "follow", "PROVIDER=GROUP: a group at an identity provider whose members are in this group (repeatable)")
	names, rest := leading(args[1:])
	if err := fs.Parse(rest); err != nil {
		return err
	}
	st, _, err := uiStore(*dir)
	if err != nil {
		return err
	}
	list := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	switch verb {
	case "list":
		all, err := st.Groups()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Println("There are no groups. Make one with: krino ui group add NAME --role ROLE")
		}
		for _, g := range all {
			var gives []string
			for _, r := range g.Roles {
				gives = append(gives, roleLabel(st, r))
			}
			for _, p := range g.Extra {
				gives = append(gives, string(p))
			}
			fmt.Printf("%s (%s)\n  gives: %s\n", g.Name, g.Label, strings.Join(gives, ", "))
			if len(g.Members) > 0 {
				fmt.Printf("  put in by hand: %s\n", strings.Join(g.Members, ", "))
			}
			for _, src := range g.Sources {
				fmt.Printf("  follows: %s at %s\n", src.Group, src.Provider)
			}
			fmt.Println()
		}
		return nil
	case "add", "change":
		if len(names) != 1 || *roles == "" {
			return errors.New(uiGroupUsage)
		}
		g := access.Group{Name: names[0], Label: *label, Summary: *about, Members: list(*members), Sources: follow}
		for _, r := range list(*roles) {
			g.Roles = append(g.Roles, access.Role(r))
		}
		for _, p := range list(*allow) {
			g.Extra = append(g.Extra, access.Permission(p))
		}
		if err := st.PutGroup(g, verb == "change"); err != nil {
			return err
		}
		if verb == "change" {
			fmt.Printf("%s is changed. Everyone in it is held to what it gives now the next time they do anything.\n", names[0])
		} else {
			fmt.Printf("Made the group %s.\n", names[0])
		}
		return nil
	case "remove":
		if len(names) != 1 {
			return errors.New(uiGroupUsage)
		}
		if err := st.RemoveGroup(names[0]); err != nil {
			return err
		}
		fmt.Printf("Removed the group %s. Everyone in it keeps only what they hold another way.\n", names[0])
		return nil
	}
	return errors.New(uiGroupUsage)
}

type roleMap map[string]access.Role

func (m roleMap) String() string { return "" }
func (m roleMap) Set(v string) error {
	i := strings.LastIndex(v, "=")
	if i <= 0 || i == len(v)-1 {
		return errors.New("write it as NAME=ROLE, for example platform-team=admin")
	}
	m[v[:i]] = access.Role(v[i+1:])
	return nil
}

// register says what to enter at the provider so that it will work with
// this console.
func register(p access.Provider, public string) string {
	if public == "" {
		public = "https://THE-ADDRESS-PEOPLE-OPEN"
	}
	public = strings.TrimSuffix(public, "/")
	switch p.Kind {
	case access.KindOIDC:
		return "At the provider, register Krino as a web application that signs people in with the\nauthorization code flow, and give it this address to send people back to (the redirect URI):\n\n  " +
			public + "/auth/provider/" + p.Name + "/return\n"
	case access.KindSAML:
		return "At the provider, add Krino as a SAML application with:\n\n" +
			"  Reply URL (ACS URL):        " + public + "/auth/saml/" + p.Name + "/acs\n" +
			"  Entity ID (audience):       " + public + "/auth/saml/" + p.Name + "/metadata\n" +
			"  Sign:                       the assertion, with SHA-256\n" +
			"  Encrypt the assertion:      no\n" +
			"  Send groups as:             an attribute called groups\n\n" +
			"A provider that can import metadata can read it from the Entity ID address once the console is running.\n"
	}
	return "Nothing needs registering at the directory. People type their directory name and password on Krino's sign-in page.\n"
}

func uiProviderCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(uiProviderUsage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("ui provider "+verb, flag.ContinueOnError)
	dir := fs.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	public := fs.String("public-url", "", "the address people open the console at, to show exactly what to register at the provider")
	kind := fs.String("type", "", "oidc, entra, google, cognito, okta, keycloak, saml, aws, ldap or active-directory")
	var p access.Provider
	groups, people, domains := roleMap{}, roleMap{}, roleMap{}
	var scopes multiFlag
	everyone := fs.String("everyone", "", "a role for everyone the provider vouches for")
	fs.StringVar(&p.Label, "label", "", "what the sign-in page calls it, for example \"Example Corp\"")
	fs.Var(groups, "group", "a group at the provider and the role it gets here, GROUP=ROLE (repeatable)")
	fs.Var(people, "person", "one person's email address and their role, EMAIL=ROLE (repeatable)")
	fs.Var(domains, "domain", "an email domain and the role everyone at it gets, DOMAIN=ROLE (repeatable)")
	fs.StringVar(&p.CAFile, "ca-file", "", "a PEM certificate authority to trust for the provider, by full path")
	// OpenID Connect
	fs.StringVar(&p.Issuer, "issuer", "", "oidc: the provider's issuer address, exactly as the provider gives it")
	fs.StringVar(&p.ClientID, "client-id", "", "oidc: the client ID the provider gave for Krino")
	fs.StringVar(&p.ClientSecret, "client-secret", "", "oidc: the client secret, by reference: env:NAME or file:/path")
	fs.StringVar(&p.GroupsClaim, "groups-claim", "", "oidc: the claim that lists a person's groups (default: groups; a dot reaches a nested claim)")
	fs.Var(&scopes, "scope", "oidc: an extra scope to ask the provider for, such as groups (repeatable)")
	tenant := fs.String("tenant", "", "entra: the directory (tenant) ID")
	region := fs.String("region", "", "cognito: the AWS region")
	pool := fs.String("user-pool", "", "cognito: the user pool ID")
	okta := fs.String("okta-domain", "", "okta: your Okta domain, for example example.okta.com")
	// SAML
	metadata := fs.String("metadata", "", "saml: the provider's metadata, as an https address or a file")
	fs.StringVar(&p.IDPEntity, "idp-entity", "", "saml: the provider's entity ID, when there is no metadata to read")
	fs.StringVar(&p.SSOURL, "sso-url", "", "saml: the provider's sign-in address, when there is no metadata to read")
	idpCert := fs.String("idp-cert", "", "saml: the provider's signing certificate, as a PEM file, when there is no metadata to read")
	fs.StringVar(&p.GroupsAttribute, "groups-attribute", "", "saml: the attribute that lists a person's groups (default: the usual names)")
	fs.StringVar(&p.EmailAttribute, "email-attribute", "", "saml: the attribute that holds a person's email address (default: the usual names)")
	// LDAP
	fs.StringVar(&p.URL, "url", "", "ldap: the directory's address, ldaps://HOST or ldap://HOST with --start-tls")
	fs.BoolVar(&p.StartTLS, "start-tls", false, "ldap: encrypt an ldap:// connection before anything is sent")
	fs.StringVar(&p.BindDN, "bind-dn", "", "ldap: the account Krino looks people up with")
	fs.StringVar(&p.BindPassword, "bind-password", "", "ldap: that account's password, by reference: env:NAME or file:/path")
	fs.StringVar(&p.UserBase, "user-base", "", "ldap: where people are, for example ou=people,dc=example,dc=com")
	fs.StringVar(&p.UserFilter, "user-filter", "", "ldap: how to find a person from the name they typed, written %s (default: (uid=%s))")
	fs.StringVar(&p.GroupBase, "group-base", "", "ldap: where groups are, when people's entries do not list their groups")
	fs.StringVar(&p.GroupFilter, "group-filter", "", "ldap: how to find a person's groups, %s being their entry (default: (member=%s))")
	names, rest := leading(args[1:])
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(uiProviderUsage)
	}
	st, _, err := uiStore(*dir)
	if err != nil {
		return err
	}
	find := func() (access.Provider, error) {
		if len(names) != 1 {
			return access.Provider{}, errors.New(uiProviderUsage)
		}
		all, err := st.Providers()
		if err != nil {
			return access.Provider{}, err
		}
		for _, have := range all {
			if have.Name == names[0] {
				return have, nil
			}
		}
		return access.Provider{}, fmt.Errorf("there is no identity provider called %q (krino ui provider list)", names[0])
	}
	show := func(p access.Provider) {
		fmt.Printf("%s: %s, shown as %q on the sign-in page\n", p.Name, map[string]string{access.KindOIDC: "OpenID Connect", access.KindSAML: "SAML 2.0", access.KindLDAP: "LDAP directory"}[p.Kind], p.Title())
		switch p.Kind {
		case access.KindOIDC:
			fmt.Printf("  Issuer:     %s\n  Client ID:  %s\n  Groups in:  the %q claim\n", p.Issuer, p.ClientID, p.GroupsClaim)
		case access.KindSAML:
			fmt.Printf("  Provider:   %s\n  Sign-in at: %s\n  Signed by:  %d certificate(s) recorded when it was set up\n", p.IDPEntity, p.SSOURL, len(p.IDPCerts))
		case access.KindLDAP:
			fmt.Printf("  Directory:  %s\n  People in:  %s, found with %s\n", p.URL, p.UserBase, p.UserFilter)
			if p.BindDN != "" {
				fmt.Printf("  Looked up as: %s\n", p.BindDN)
			}
		}
		fmt.Println("  Who gets which role:")
		for _, m := range p.Mapping() {
			fmt.Printf("    %-44s %s\n", m[0], roleLabel(st, access.Role(m[1])))
		}
	}
	switch verb {
	case "list":
		all, err := st.Providers()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Println("No identity provider is set. People sign in with the accounts Krino keeps (krino ui user list).\nAdd one: krino ui provider add NAME --type TYPE ...")
			return nil
		}
		sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
		for _, p := range all {
			show(p)
			fmt.Println()
		}
		return nil
	case "add":
		if len(names) != 1 || *kind == "" {
			return errors.New(uiProviderUsage)
		}
		p.Name = names[0]
		if len(groups) > 0 {
			p.Groups = groups
		}
		if len(people) > 0 {
			p.People = people
		}
		if len(domains) > 0 {
			p.Domains = domains
		}
		p.Everyone, p.Scopes = access.Role(*everyone), scopes
		// Each type fills in what is usual for that provider. Anything
		// given explicitly is kept.
		if err := providerPreset(*kind, map[string]string{"tenant": *tenant, "region": *region, "user_pool": *pool, "okta_domain": *okta}, &p); err != nil {
			return fmt.Errorf("%w\n\n%s", err, uiProviderUsage)
		}
		if p.Kind == access.KindSAML {
			switch {
			case *metadata != "":
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				md, err := access.ReadIDPMetadata(ctx, *metadata, p.CAFile)
				cancel()
				if err != nil {
					return err
				}
				p.IDPEntity, p.SSOURL, p.IDPCerts = md.Entity, md.SSOURL, md.Certs
			case *idpCert != "":
				cert, err := certificateFile(*idpCert)
				if err != nil {
					return err
				}
				p.IDPCerts = []string{cert}
			default:
				return errors.New("give the provider's metadata with --metadata (an https address or a file); or, without it, --idp-entity, --sso-url and --idp-cert")
			}
		}
		if err := st.PutProvider(p); err != nil {
			return err
		}
		saved, err := func() (access.Provider, error) { names = []string{p.Name}; return find() }()
		if err != nil {
			return err
		}
		if len(saved.Mapping()) == 0 {
			fmt.Println("It is set up, but gives nobody a role yet. Give roles with --group, --person, --domain or --everyone,\nor on the Groups page set a group to follow one of its groups.")
		} else {
			fmt.Println("People can now sign in through it.")
		}
		show(saved)
		fmt.Println("\n" + register(saved, *public))
		switch *kind {
		case "entra":
			fmt.Println("Entra ID sends groups as IDs, not names: map each group's Object ID, or add a groups claim that sends names.\nIn the app registration, under Token configuration, add the groups claim to the ID token.")
		case "google":
			fmt.Println("Google does not send groups. Give roles by domain (--domain example.com=user) or by person (--person ada@example.com=admin).")
		case "active-directory":
			_, _ = os.Stdout.WriteString("Groups are read from each person's memberOf, by the group's name or its full name.\nTo count groups inside groups, add: --group-base DC=... --group-filter \"(member:1.2.840.113556.1.4.1941:=%s)\"\n")
		case "aws":
			fmt.Println("In IAM Identity Center, add a custom SAML 2.0 application, and map an attribute called groups to the groups a person is in.")
		}
		fmt.Printf("Try the settings now with: krino ui provider check %s\nRestart the console for the change to apply.\n", p.Name)
		return nil
	case "show":
		p, err := find()
		if err != nil {
			return err
		}
		show(p)
		fmt.Println("\n" + register(p, *public))
		return nil
	case "check":
		p, err := find()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		said, err := providerCheck(ctx, p)
		if err != nil {
			return err
		}
		fmt.Println(said)
		return nil
	case "remove":
		p, err := find()
		if err != nil {
			return err
		}
		if err := st.RemoveProvider(p.Name); err != nil {
			return err
		}
		fmt.Printf("Sign-in through %s is removed. Restart the console for the change to apply.\n", p.Name)
		return nil
	}
	return errors.New(uiProviderUsage)
}
