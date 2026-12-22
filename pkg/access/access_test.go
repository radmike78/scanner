package access

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEachBuiltInRoleMayDoOnlyWhatItIsFor(t *testing.T) {
	st := newStore(t)
	want := map[Role][]Permission{
		Admin:   Permissions,
		User:    {ReadReports, DownloadReports, Scan, ScanConnected, AskModel},
		Auditor: {ReadReports, DownloadReports, ReadActivity},
	}
	if err := st.Add("ada", Admin, "correct horse battery", false); err != nil {
		t.Fatal(err)
	}
	for role, may := range want {
		g, ok := st.Grant([]Role{role}, nil)
		if !ok {
			t.Fatalf("%s is not a role", role)
		}
		allowed := Allowed{}
		for _, p := range may {
			allowed[p] = true
		}
		for _, p := range Permissions {
			if g.Allowed[p] != allowed[p] {
				t.Errorf("%s and %s: got %v, want %v", role, p, g.Allowed[p], allowed[p])
			}
		}
	}
	// Nothing that changes anything is open to a user or an auditor, and
	// a role that does not exist allows nothing.
	for _, role := range []Role{User, Auditor} {
		g, _ := st.Grant([]Role{role}, nil)
		for _, p := range Permissions {
			if p.Changes() && g.Allowed[p] {
				t.Errorf("%s must not be able to %s", role, p)
			}
		}
	}
	for _, role := range []Role{"", "root", "Admin"} {
		if g, ok := st.Grant([]Role{role}, []Permission{Fix}); ok || g.Allowed[Fix] {
			t.Errorf("%q allowed something", role)
		}
	}
	if g, _ := st.Grant([]Role{Auditor}, nil); g.Allowed[Scan] || g.Label != "Auditor" {
		t.Errorf("an auditor starts nothing: %+v", g)
	}
}

// An administrator can make a role of chosen permissions, and give one
// person more than their role.
func TestRolesCanBeMadeAndPeopleGivenMore(t *testing.T) {
	st := newStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Add("ada", Admin, "correct horse battery", false))
	must(st.PutRole(CustomRole{Name: "remediator", Label: "Remediator", Permissions: []Permission{Fix, ReadReports, Scan, Fix}}, false))
	for what, r := range map[string]CustomRole{
		"a built-in name":       {Name: "admin", Permissions: []Permission{Fix}},
		"a name with capitals":  {Name: "Remediator", Permissions: []Permission{Fix}},
		"nothing allowed":       {Name: "empty"},
		"an unknown permission": {Name: "odd", Permissions: []Permission{"sudo"}},
		"a name already taken":  {Name: "remediator", Permissions: []Permission{Fix}},
	} {
		if err := st.PutRole(r, false); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	must(st.Add("rem", "remediator", "another long password", false))
	if err := st.Add("x", "nosuchrole", "another long password", false); err == nil {
		t.Error("an account was given a role that does not exist")
	}
	a, _ := st.Still("rem")
	g, ok := st.Grant([]Role{a.Role}, a.Extra)
	if !ok || !g.Allowed[Fix] || !g.Allowed[Scan] || g.Allowed[Connect] || g.Allowed[ManagePeople] || g.Label != "Remediator" || len(g.Allowed.List()) != 3 {
		t.Fatalf("a made role: %+v", g)
	}
	// One person, a little more than their role.
	must(st.Add("sam", User, "a third long password", false))
	must(st.SetExtra("sam", []Permission{Fix, Scan}))
	if err := st.SetExtra("sam", []Permission{"sudo"}); err == nil {
		t.Error("an unknown permission was given to a person")
	}
	a, _ = st.Still("sam")
	g, _ = st.Grant([]Role{a.Role}, a.Extra)
	if !g.Allowed[Fix] || g.Allowed[Connect] || g.Label != "User, plus 1 more permission" {
		t.Errorf("a person given more: %+v", g)
	}
	// Changing the role changes what everyone who has it may do.
	must(st.PutRole(CustomRole{Name: "remediator", Label: "Remediator", Permissions: []Permission{ReadReports}}, true))
	a, _ = st.Still("rem")
	if g, _ = st.Grant([]Role{a.Role}, a.Extra); g.Allowed[Fix] {
		t.Error("a permission taken out of a role is still held")
	}
	// A role somebody has is not removed from under them.
	if err := st.RemoveRole("remediator"); err == nil {
		t.Error("a role in use was removed")
	}
	if err := st.RemoveRole("user"); err == nil {
		t.Error("a built-in role was removed")
	}
	must(st.SetRole("rem", Auditor))
	must(st.RemoveRole("remediator"))
	if _, ok := st.Grant([]Role{"remediator"}, nil); ok {
		t.Error("a removed role still allows something")
	}
	// Someone in two roles holds what either allows.
	g, _ = st.Grant([]Role{User, Auditor, User}, nil)
	if !g.Allowed[Scan] || !g.Allowed[ReadActivity] || g.Allowed[Fix] || g.Label != "Auditor and User" {
		t.Errorf("two roles: %+v", g)
	}
	if all := (Allowed{Fix: true, Scan: true}); !g.Allowed.Covers(Allowed{Scan: true}) || g.Allowed.Covers(all) {
		t.Error("holding everything another holds is worked out wrongly")
	}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	return &Store{Path: filepath.Join(t.TempDir(), "access.json")}
}

func TestAccountsAreCheckedByPasswordAndNeverStoreIt(t *testing.T) {
	s := newStore(t)
	if err := s.Add("sam", User, "correct horse battery", false); err == nil {
		t.Fatal("the first account must be an administrator")
	}
	if err := s.Add("Ada", Admin, "correct horse battery", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("sam", User, "short", false); err == nil {
		t.Error("a short password was accepted")
	}
	if err := s.Add("sam", User, "sam", false); err == nil {
		t.Error("the name was accepted as the password")
	}
	if err := s.Add("sam", "owner", "another long password", false); err == nil {
		t.Error("an unknown role was accepted")
	}
	if err := s.Add("../sam", User, "another long password", false); err == nil {
		t.Error("an unsafe name was accepted")
	}
	if err := s.Add("sam", User, "another long password", true); err != nil {
		t.Fatal(err)
	}
	if err := s.Add("sam", Auditor, "yet another password", false); err == nil {
		t.Error("a second account with the same name was accepted")
	}

	a, err := s.Verify("ADA ", "correct horse battery")
	if err != nil || a.Name != "ada" || a.Role != Admin || a.Password != "" {
		t.Fatalf("the right password was refused, or the hash was handed back: %+v %v", a, err)
	}
	for _, tc := range [][2]string{{"ada", "wrong password here"}, {"nobody", "correct horse battery"}, {"ada", ""}} {
		if _, err := s.Verify(tc[0], tc[1]); err != ErrSignIn {
			t.Errorf("%v: got %v, want the one refusal that names no reason", tc, err)
		}
	}
	if b, _ := s.Verify("sam", "another long password"); !b.MustChange {
		t.Error("a password somebody else chose must be changed at first sign-in")
	}

	raw, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "correct horse") || !strings.Contains(string(raw), "pbkdf2-sha256$600000$") {
		t.Errorf("the file must hold a stretched hash and never the password:\n%s", raw)
	}
	if info, _ := os.Stat(s.Path); info.Mode().Perm() != 0o600 {
		t.Errorf("the accounts file is %v, want readable by its owner only", info.Mode().Perm())
	}
	// A file other accounts could read is refused rather than trusted.
	if err := os.Chmod(s.Path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify("ada", "correct horse battery"); err == nil || err == ErrSignIn {
		t.Errorf("an accounts file others can read was used: %v", err)
	}
}

func TestThereIsAlwaysAnAdministrator(t *testing.T) {
	s := newStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.Add("ada", Admin, "correct horse battery", false))
	must(s.Add("sam", User, "another long password", false))
	for name, err := range map[string]error{
		"removing": s.Remove("ada"), "demoting": s.SetRole("ada", User), "disabling": s.SetDisabled("ada", true),
	} {
		if err != ErrLastAdmin {
			t.Errorf("%s the only administrator: got %v", name, err)
		}
	}
	must(s.SetRole("sam", Admin))
	must(s.SetDisabled("ada", true))
	if _, err := s.Verify("ada", "correct horse battery"); err != ErrSignIn {
		t.Error("a disabled account signed in")
	}
	if err := s.Remove("sam"); err != ErrLastAdmin {
		t.Errorf("removing the only administrator who can sign in: got %v", err)
	}
	must(s.SetPassword("sam", "a brand new password", false))
	if err := s.SetPassword("sam", "a brand new password", false); err == nil {
		t.Error("the same password was accepted as a change")
	}
	if _, err := s.Verify("sam", "another long password"); err != ErrSignIn {
		t.Error("the old password still works")
	}
	// A provider that maps a group to administrator counts.
	must(s.PutProvider(Provider{Name: "sso", Kind: KindOIDC, Issuer: "https://id.example.com", ClientID: "krino", Groups: map[string]Role{"platform": Admin}}))
	must(s.Remove("sam"))
	if err := s.RemoveProvider("sso"); err != ErrLastAdmin {
		t.Errorf("removing the provider that holds the only administrators: got %v", err)
	}
}

func TestProviderSettingsAreChecked(t *testing.T) {
	known := func(r Role) bool { return r.BuiltIn() || r == "remediator" }
	oidc := func(p Provider) Provider { p.Name, p.Kind = "sso", KindOIDC; return p }
	ok := oidc(Provider{Issuer: "https://id.example.com/realms/corp", ClientID: "krino", ClientSecret: "env:KRINO_OIDC",
		Groups: map[string]Role{"sec": Auditor, "fixers": "remediator"}, Domains: map[string]Role{"@Example.COM": User}})
	if err := ok.check(known); err != nil || ok.GroupsClaim != "groups" || ok.Domains["example.com"] != User {
		t.Fatalf("%v %+v", err, ok)
	}
	dir := Provider{Name: "ad", Kind: KindLDAP, URL: "ldaps://dc.example.com", UserBase: "dc=example,dc=com", Groups: map[string]Role{"CN=Platform,OU=Groups,DC=example,DC=com": Admin}}
	if err := dir.check(known); err != nil || dir.UserFilter != "(uid=%s)" || dir.Groups["cn=platform,ou=groups,dc=example,dc=com"] != Admin {
		t.Fatalf("%v %+v", err, dir)
	}
	for name, p := range map[string]Provider{
		"plain http":               oidc(Provider{Issuer: "http://id.example.com", ClientID: "krino", Groups: map[string]Role{"a": User}}),
		"secret given":             oidc(Provider{Issuer: "https://id.example.com", ClientID: "krino", ClientSecret: "hunter2", Groups: map[string]Role{"a": User}}),
		"nobody mapped":            oidc(Provider{Issuer: "https://id.example.com", ClientID: "krino"}),
		"unknown role":             oidc(Provider{Issuer: "https://id.example.com", ClientID: "krino", Groups: map[string]Role{"a": "owner"}}),
		"everyone, unknown role":   oidc(Provider{Issuer: "https://id.example.com", ClientID: "krino", Everyone: "owner"}),
		"no client":                oidc(Provider{Issuer: "https://id.example.com", Groups: map[string]Role{"a": User}}),
		"person not an email":      oidc(Provider{Issuer: "https://id.example.com", ClientID: "krino", People: map[string]Role{"ada": Admin}}),
		"a domain that is not":     oidc(Provider{Issuer: "https://id.example.com", ClientID: "krino", Domains: map[string]Role{"everyone": User}}),
		"no name":                  {Kind: KindOIDC, Issuer: "https://id.example.com", ClientID: "krino", Everyone: User},
		"unknown kind":             {Name: "x", Kind: "kerberos", Everyone: User},
		"directory in the clear":   {Name: "d", Kind: KindLDAP, URL: "ldap://dc.example.com", UserBase: "dc=example,dc=com", Everyone: User},
		"directory password given": {Name: "d", Kind: KindLDAP, URL: "ldaps://dc.example.com", UserBase: "dc=example,dc=com", BindDN: "cn=krino", BindPassword: "hunter2", Everyone: User},
		"filter without a name":    {Name: "d", Kind: KindLDAP, URL: "ldaps://dc.example.com", UserBase: "dc=example,dc=com", UserFilter: "(objectClass=person)", Everyone: User},
		"a broken filter":          {Name: "d", Kind: KindLDAP, URL: "ldaps://dc.example.com", UserBase: "dc=example,dc=com", UserFilter: "(uid=%s", Everyone: User},
		"saml with no certificate": {Name: "s", Kind: KindSAML, IDPEntity: "https://idp.example.com", SSOURL: "https://idp.example.com/sso", Everyone: User},
	} {
		if err := p.check(known); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A directory on this machine, or one that upgrades the connection, is fine.
	for _, p := range []Provider{
		{Name: "d", Kind: KindLDAP, URL: "ldap://127.0.0.1:3389", UserBase: "dc=example,dc=com", Everyone: User},
		{Name: "d", Kind: KindLDAP, URL: "ldap://dc.example.com", StartTLS: true, UserBase: "dc=example,dc=com", Everyone: User},
	} {
		if err := p.check(known); err != nil {
			t.Errorf("%+v: %v", p.URL, err)
		}
	}
}

func TestSessionsEndWhenIdleTooLongOrWhenThePersonChanges(t *testing.T) {
	now := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	s := NewSessions()
	s.Now = func() time.Time { return now }
	id, err := s.Start(Session{Name: "ada", Roles: []Role{Admin}, Allowed: Allowed{Fix: true}, Source: "account"})
	if err != nil || len(id) != 64 {
		t.Fatal(id, err)
	}
	if _, ok := s.Get("0000000000000000000000000000000000000000000000000000000000000000"); ok {
		t.Error("a made-up value was accepted")
	}
	now = now.Add(50 * time.Minute)
	if got, ok := s.Get(id); !ok || !got.Can(Fix) {
		t.Fatal("a session in use was ended")
	}
	now = now.Add(50 * time.Minute)
	if _, ok := s.Get(id); !ok {
		t.Fatal("using a session did not keep it")
	}
	now = now.Add(61 * time.Minute)
	if _, ok := s.Get(id); ok {
		t.Error("an idle session was kept")
	}

	id, _ = s.Start(Session{Name: "ada", Roles: []Role{Admin}, Allowed: Allowed{Fix: true}, Source: "account"})
	for range 30 {
		now = now.Add(30 * time.Minute)
		s.Get(id)
	}
	if _, ok := s.Get(id); ok {
		t.Error("a session outlived the longest a session may last")
	}

	a, _ := s.Start(Session{Name: "sam", Roles: []Role{User}, Source: "account"})
	b, _ := s.Start(Session{Name: "sam", Roles: []Role{User}, Source: "account"})
	other, _ := s.Start(Session{Name: "sam", Roles: []Role{Auditor}, Source: "provider"})
	s.EndFor("sam", "account", b)
	if _, ok := s.Get(a); ok {
		t.Error("a person's other sessions were kept after their account changed")
	}
	if _, ok := s.Get(b); !ok {
		t.Error("the browser making the change was signed out")
	}
	if _, ok := s.Get(other); !ok {
		t.Error("somebody of the same name at the provider was signed out")
	}

	must, _ := s.Start(Session{Name: "new", Roles: []Role{Admin}, Allowed: Allowed{Fix: true, ReadReports: true}, Source: "account", MustChange: true})
	if got, _ := s.Get(must); got.Can(ReadReports) || got.Can(Fix) {
		t.Error("a session that must change its password may do nothing else")
	}
	s.Changed(must)
	if got, _ := s.Get(must); !got.Can(Fix) {
		t.Error("changing the password did not release the session")
	}
	var last string
	for range 15 {
		last, _ = s.Start(Session{Name: "busy", Roles: []Role{User}, Source: "account"})
	}
	n := 0
	for _, v := range s.m {
		if v.Name == "busy" {
			n++
		}
	}
	if _, ok := s.Get(last); n != maxSessionsPerson || !ok {
		t.Errorf("one person holds %d sessions, want %d with the newest kept", n, maxSessionsPerson)
	}
}

func TestGuessingIsSlowedDown(t *testing.T) {
	now := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	l := NewLimiter()
	l.Now = func() time.Time { return now }
	for range 4 {
		l.Fail("ada", 5)
	}
	if l.Wait("ada") != 0 {
		t.Fatal("locked out before the fifth wrong password")
	}
	l.Fail("ada", 5)
	if w := l.Wait("ada"); w != time.Minute {
		t.Fatalf("after five wrong passwords: wait %v, want a minute", w)
	}
	if l.Wait("sam") != 0 {
		t.Error("one name's wrong passwords locked out another")
	}
	now = now.Add(61 * time.Second)
	l.Fail("ada", 5)
	if w := l.Wait("ada"); w != 2*time.Minute {
		t.Errorf("the wait did not grow: %v", w)
	}
	l.Clear("ada")
	if l.Wait("ada") != 0 {
		t.Error("a right password did not clear the count")
	}
}

func TestActivityIsKeptAndReadNewestFirst(t *testing.T) {
	a := &Activity{Path: filepath.Join(t.TempDir(), "state", "activity.log")}
	if got, err := a.Recent(10); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	for _, e := range []Event{
		{Who: "ada", Role: "Administrator", Action: "signed in", Outcome: "ok", From: "10.0.0.7"},
		{Who: "sam", Role: "User", Action: "ran a fix", Target: "registry.example/shop/web:1.0", Outcome: "refused", Detail: "line one\nline two"},
		{Who: "eve", Role: "Auditor", Action: "opened a report", Target: strings.Repeat("x", 5000), Outcome: "ok"},
	} {
		if err := a.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := a.Recent(2)
	if err != nil || len(got) != 2 || got[0].Who != "eve" || got[1].Who != "sam" || got[1].Outcome != "refused" {
		t.Fatalf("%+v %v", got, err)
	}
	if len(got[0].Target) > activityField+4 {
		t.Error("a very long value was kept whole")
	}
	raw, _ := os.ReadFile(a.Path)
	if n := strings.Count(string(raw), "\n"); n != 3 {
		t.Errorf("each event is one line: %d lines", n)
	}
	if info, _ := os.Stat(a.Path); info.Mode().Perm() != 0o600 {
		t.Errorf("the record is %v, want readable by its owner only", info.Mode().Perm())
	}
}
