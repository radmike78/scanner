package access

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEachRoleMayDoOnlyWhatItIsFor(t *testing.T) {
	want := map[Role][]Permission{
		Admin:   {ReadReports, Scan, Fix, Connect, ManagePeople, ReadActivity},
		User:    {ReadReports, Scan},
		Auditor: {ReadReports, ReadActivity},
	}
	for role, may := range want {
		allowed := map[Permission]bool{}
		for _, p := range may {
			allowed[p] = true
		}
		for _, p := range Permissions {
			if role.Can(p) != allowed[p] {
				t.Errorf("%s and %s: got %v, want %v", role, p, role.Can(p), allowed[p])
			}
		}
	}
	// Nothing that changes anything outside Krino is open to a user or an auditor.
	for _, role := range []Role{User, Auditor, "", "root", "Admin"} {
		for _, p := range []Permission{Fix, Connect, ManagePeople} {
			if role.Can(p) {
				t.Errorf("%q must not be able to %s", role, p)
			}
		}
	}
	if Auditor.Can(Scan) {
		t.Error("an auditor starts nothing")
	}
	if Highest(Auditor, User) != User || Highest(User, Admin, Auditor) != Admin || Highest("", "nobody") != "" {
		t.Error("the more trusted of two roles is the one that applies, and an unknown role is none")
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
	must(s.SetProvider(Provider{Issuer: "https://id.example.com", ClientID: "krino", Groups: map[string]Role{"platform": Admin}}))
	must(s.Remove("sam"))
	if err := s.RemoveProvider(); err != ErrLastAdmin {
		t.Errorf("removing the provider that holds the only administrators: got %v", err)
	}
}

func TestProviderSettingsAreChecked(t *testing.T) {
	ok := Provider{Issuer: "https://id.example.com/realms/corp", ClientID: "krino", ClientSecret: "env:KRINO_OIDC", Groups: map[string]Role{"sec": Auditor}}
	if err := ok.check(); err != nil || ok.GroupsClaim != "groups" {
		t.Fatalf("%v %q", err, ok.GroupsClaim)
	}
	for name, p := range map[string]Provider{
		"plain http":          {Issuer: "http://id.example.com", ClientID: "krino", Groups: map[string]Role{"a": User}},
		"secret given":        {Issuer: "https://id.example.com", ClientID: "krino", ClientSecret: "hunter2", Groups: map[string]Role{"a": User}},
		"nobody mapped":       {Issuer: "https://id.example.com", ClientID: "krino"},
		"unknown role":        {Issuer: "https://id.example.com", ClientID: "krino", Groups: map[string]Role{"a": "owner"}},
		"no client":           {Issuer: "https://id.example.com", Groups: map[string]Role{"a": User}},
		"person not an email": {Issuer: "https://id.example.com", ClientID: "krino", People: map[string]Role{"ada": Admin}},
	} {
		if err := p.check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSessionsEndWhenIdleTooLongOrWhenThePersonChanges(t *testing.T) {
	now := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	s := NewSessions()
	s.Now = func() time.Time { return now }
	id, err := s.Start(Session{Name: "ada", Role: Admin, Source: "account"})
	if err != nil || len(id) != 64 {
		t.Fatal(id, err)
	}
	if _, ok := s.Get("0000000000000000000000000000000000000000000000000000000000000000"); ok {
		t.Error("a made-up value was accepted")
	}
	now = now.Add(50 * time.Minute)
	if got, ok := s.Get(id); !ok || got.Role != Admin {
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

	id, _ = s.Start(Session{Name: "ada", Role: Admin, Source: "account"})
	for range 30 {
		now = now.Add(30 * time.Minute)
		s.Get(id)
	}
	if _, ok := s.Get(id); ok {
		t.Error("a session outlived the longest a session may last")
	}

	a, _ := s.Start(Session{Name: "sam", Role: User, Source: "account"})
	b, _ := s.Start(Session{Name: "sam", Role: User, Source: "account"})
	other, _ := s.Start(Session{Name: "sam", Role: Auditor, Source: "provider"})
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

	must, _ := s.Start(Session{Name: "new", Role: Admin, Source: "account", MustChange: true})
	if got, _ := s.Get(must); got.Can(ReadReports) || got.Can(Fix) {
		t.Error("a session that must change its password may do nothing else")
	}
	s.Changed(must)
	if got, _ := s.Get(must); !got.Can(Fix) {
		t.Error("changing the password did not release the session")
	}
	var last string
	for range 15 {
		last, _ = s.Start(Session{Name: "busy", Role: User, Source: "account"})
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
		{Who: "ada", Role: Admin, Action: "signed in", Outcome: "ok", From: "10.0.0.7"},
		{Who: "sam", Role: User, Action: "ran a fix", Target: "registry.example/shop/web:1.0", Outcome: "refused", Detail: "line one\nline two"},
		{Who: "eve", Role: Auditor, Action: "opened a report", Target: strings.Repeat("x", 5000), Outcome: "ok"},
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
