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
// console: the first administrator, and the identity provider. Everything
// after that an administrator can do from the People page.

func uiStore(dir string) (*access.Store, string, error) {
	dir, err := uiDir(dir)
	if err != nil {
		return nil, "", err
	}
	return &access.Store{Path: filepath.Join(dir, uiAccessFile)}, dir, nil
}

const uiUserUsage = `usage: krino ui user add NAME --role admin|user|auditor [--password-file FILE]
       krino ui user list
       krino ui user role NAME admin|user|auditor
       krino ui user password NAME [--password-file FILE]
       krino ui user disable|enable|remove NAME`

func uiUserCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(uiUserUsage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("ui user "+verb, flag.ContinueOnError)
	dir := fs.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	role := fs.String("role", "", "admin, user or auditor")
	pwFile := fs.String("password-file", "", "a file only you can read that holds the password; without it Krino makes one up for the person to replace")
	rest := args[1:]
	var names []string
	for len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		names, rest = append(names, rest[0]), rest[1:]
	}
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
		fmt.Fprintln(tw, "NAME\tROLE\tSTATE\tADDED")
		for _, a := range all {
			state := "can sign in"
			switch {
			case a.Disabled:
				state = "stopped"
			case a.MustChange:
				state = "has not signed in yet"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, a.Role.Label(), state, a.Added.Format("2006-01-02"))
		}
		return tw.Flush()
	case "add":
		name, err := one()
		if err != nil {
			return err
		}
		if *role == "" {
			return errors.New("say what they may do: --role admin, --role user or --role auditor")
		}
		pw, made, err := password()
		if err != nil {
			return err
		}
		if err := st.Add(name, access.Role(*role), pw, made); err != nil {
			return err
		}
		fmt.Printf("Added %s as %s. %s\n", name, access.Role(*role).Label(), access.Role(*role).Summary())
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
		fmt.Printf("%s is now %s. It applies the next time they do anything.\n", name, access.Role(names[1]).Label())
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

const uiProviderUsage = `usage: krino ui provider set --issuer URL --client-id ID [--client-secret env:NAME|file:/PATH]
                             --group GROUP=admin|user|auditor ... [--person EMAIL=ROLE ...]
                             [--label TEXT] [--groups-claim NAME] [--scope NAME ...] [--ca-file /PATH]
       krino ui provider show
       krino ui provider check
       krino ui provider remove`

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

func uiProviderCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(uiProviderUsage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("ui provider "+verb, flag.ContinueOnError)
	dir := fs.String("dir", "", "where the console keeps its accounts (default: ~/.local/state/krino/console)")
	var p access.Provider
	groups, people := roleMap{}, roleMap{}
	var scopes multiFlag
	fs.StringVar(&p.Issuer, "issuer", "", "the provider's issuer address, exactly as the provider gives it")
	fs.StringVar(&p.ClientID, "client-id", "", "the client ID the provider gave for Krino")
	fs.StringVar(&p.ClientSecret, "client-secret", "", "the client secret, by reference: env:NAME or file:/path. Never the value")
	fs.StringVar(&p.Label, "label", "", "what the sign-in button says, for example \"Company sign-in\"")
	fs.StringVar(&p.GroupsClaim, "groups-claim", "", "the claim that lists a person's groups (default: groups; a dot reaches a nested claim)")
	fs.StringVar(&p.CAFile, "ca-file", "", "a PEM certificate authority to trust for the provider, by full path")
	fs.Var(groups, "group", "a group at the provider and the role it gets here, GROUP=ROLE (repeatable)")
	fs.Var(people, "person", "one person's email address and their role, EMAIL=ROLE (repeatable)")
	fs.Var(&scopes, "scope", "an extra scope to ask the provider for, such as groups (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(uiProviderUsage)
	}
	st, _, err := uiStore(*dir)
	if err != nil {
		return err
	}
	show := func(p *access.Provider) {
		fmt.Printf("Issuer:     %s\nClient ID:  %s\n", p.Issuer, p.ClientID)
		if p.ClientSecret != "" {
			fmt.Printf("Secret:     %s\n", p.ClientSecret)
		}
		fmt.Printf("Groups in:  the %q claim\n", p.GroupsClaim)
		var lines []string
		for g, r := range p.Groups {
			lines = append(lines, fmt.Sprintf("  group %-28s %s", g, r.Label()))
		}
		for e, r := range p.People {
			lines = append(lines, fmt.Sprintf("  %-34s %s", e, r.Label()))
		}
		sort.Strings(lines)
		fmt.Println("Who gets which role:\n" + strings.Join(lines, "\n"))
	}
	switch verb {
	case "set":
		if len(groups) > 0 {
			p.Groups = groups
		}
		if len(people) > 0 {
			p.People = people
		}
		p.Scopes = scopes
		if err := st.SetProvider(p); err != nil {
			return err
		}
		saved, err := st.Provider()
		if err != nil {
			return err
		}
		fmt.Println("People can now sign in through your identity provider.")
		show(saved)
		fmt.Println("\nAt the provider, register this as the address to send people back to:\n\n  https://THE-ADDRESS-PEOPLE-OPEN/auth/provider/return\n\n" +
			"It is the console's --public-url followed by /auth/provider/return.\nCheck the settings now with: krino ui provider check\nRestart the console for the change to apply.")
		return nil
	case "show":
		saved, err := st.Provider()
		if err != nil {
			return err
		}
		if saved == nil {
			fmt.Println("No identity provider is set. People sign in with the accounts Krino keeps (krino ui user list).")
			return nil
		}
		show(saved)
		return nil
	case "check":
		saved, err := st.Provider()
		if err != nil {
			return err
		}
		if saved == nil {
			return errors.New("no identity provider is set: krino ui provider set ...")
		}
		// The address to come back to plays no part in this check.
		si, err := access.NewSignIn(*saved, "https://krino.invalid/auth/provider/return")
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := si.Check(ctx); err != nil {
			return err
		}
		fmt.Println("The provider answers, describes itself under that issuer, and publishes signing keys Krino can use.\nThe client ID, the secret and the group names are proven the first time somebody signs in.")
		return nil
	case "remove":
		if err := st.RemoveProvider(); err != nil {
			return err
		}
		fmt.Println("Sign-in through the identity provider is removed. Restart the console for the change to apply.")
		return nil
	}
	return errors.New(uiProviderUsage)
}
