package access

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// directory is an LDAP server for tests. It answers sign-ins and searches
// over a real connection, and remembers what it was asked.
type directory struct {
	t        *testing.T
	ln       net.Listener
	people   map[string]dirPerson // by full name
	searches []string
	binds    []string
	// large makes it a directory with more groups than it lists at once.
	large bool
}

type dirPerson struct {
	uid, password, cn, mail string
	memberOf                []string
	// control is userAccountControl, as Active Directory keeps it, and
	// locked is nsAccountLock, as a 389 or FreeIPA directory does.
	control, locked string
}

const (
	dirSvc     = "cn=krino,ou=services,dc=corp,dc=example"
	dirSvcPass = "service-password"
)

func newDirectory(t *testing.T) *directory {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &directory{t: t, ln: ln, people: map[string]dirPerson{
		"uid=grace,ou=people,dc=corp,dc=example":   {uid: "grace", password: "grace-directory-pass", cn: "Grace Hopper", mail: "Grace@corp.example", memberOf: []string{"CN=Platform,OU=Groups,DC=corp,DC=example"}},
		"uid=alan,ou=people,dc=corp,dc=example":    {uid: "alan", password: "alan-directory-pass", cn: "Alan Turing", mail: "alan@corp.example"},
		"uid=mallory,ou=people,dc=corp,dc=example": {uid: "mallory", password: "mallory-directory-pass", cn: "Mallory"},
	}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
	return d
}

// equals reads the simplest filter, (name=value), which is all the
// directory in these tests is asked once names have been put in.
func equals(f tlv) (string, string) {
	if f.class == berContext && (f.tag == 0 || f.tag == 1) { // (&...) or (|...): the last test decides
		kids, _ := f.children()
		return equals(kids[len(kids)-1])
	}
	if f.class == berContext && f.tag == 7 { // (name=*): anything with that name
		return strings.ToLower(string(f.value)), "*"
	}
	if f.class != berContext || f.tag != 3 {
		return "", ""
	}
	kv, _ := f.children()
	return strings.ToLower(string(kv[0].value)), string(kv[1].value)
}

func (d *directory) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	who := ""
	result := func(id []byte, tag, code int) {
		_, _ = c.Write(berSeq(id, ber(berApplication, tag, true, berNum(10, code), berStr(""), berStr(""))))
	}
	for {
		msg, err := readTLV(r)
		if err != nil {
			return
		}
		parts, _ := msg.children()
		id := ber(berUniversal, 2, false, parts[0].value)
		op := parts[1]
		switch op.tag {
		case 0: // sign in
			f, _ := op.children()
			dn, pw := string(f[1].value), string(f[2].value)
			d.binds = append(d.binds, dn)
			p, known := d.people[dn]
			switch {
			case dn == dirSvc && pw == dirSvcPass, known && pw == p.password:
				who = dn
				result(id, 1, ldapSuccess)
			case pw == "":
				// As real directories do: no password is "nobody", and succeeds.
				who = ""
				result(id, 1, ldapSuccess)
			default:
				result(id, 1, ldapInvalidCredentials)
			}
		case 3: // search
			f, _ := op.children()
			base := string(f[0].value)
			attr, value := equals(f[6])
			d.searches = append(d.searches, base+" "+attr+"="+value)
			if who != dirSvc {
				result(id, 5, 50) // not allowed
				continue
			}
			entry := func(dn string, attrs map[string][]string) {
				var list [][]byte
				for k, vals := range attrs {
					var set [][]byte
					for _, v := range vals {
						set = append(set, berStr(v))
					}
					list = append(list, berSeq(berStr(k), ber(berUniversal, 17, true, set...)))
				}
				// Written with a long-form length, as Active Directory does.
				body := append(berStr(dn), berSeq(list...)...)
				n := len(body)
				_, _ = c.Write(berSeq(id, append([]byte{0x64, 0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)))
			}
			switch {
			case strings.HasSuffix(base, "ou=people,dc=corp,dc=example") && attr == "uid":
				for dn, p := range d.people {
					if strings.EqualFold(p.uid, value) || value == "*" { // a directory ignores capitals
						attrs := map[string][]string{"cn": {p.cn}, "mail": {p.mail}, "memberOf": p.memberOf}
						if p.control != "" {
							attrs["userAccountControl"] = []string{p.control}
						}
						if p.locked != "" {
							attrs["nsAccountLock"] = []string{p.locked}
						}
						entry(dn, attrs)
					}
				}
			case base == "ou=groups,dc=corp,dc=example" && attr == "objectclass":
				// Asked for every group, with who is in each.
				entry("cn=readers,ou=groups,dc=corp,dc=example", map[string][]string{"cn": {"readers"}, "member": {"uid=alan,ou=people,dc=corp,dc=example"}})
				entry("cn=developers,ou=groups,dc=corp,dc=example", map[string][]string{"cn": {"developers"}, "description": {"People who build things"},
					"member": {"uid=alan,ou=people,dc=corp,dc=example", "uid=grace,ou=people,dc=corp,dc=example"}})
				if d.large {
					// A very large group, handed back a part at a time, and
					// more groups than the directory gives for one search.
					entry("cn=everyone,ou=groups,dc=corp,dc=example", map[string][]string{"cn": {"everyone"}, "member;range=0-1": {"uid=alan,ou=people,dc=corp,dc=example", "uid=grace,ou=people,dc=corp,dc=example"}})
					result(id, 5, ldapSizeLimit)
					continue
				}
			case base == "ou=groups,dc=corp,dc=example" && attr == "member":
				if strings.HasPrefix(value, "uid=alan,") {
					entry("cn=developers,ou=groups,dc=corp,dc=example", map[string][]string{"cn": {"developers"}})
					entry("cn=readers,ou=groups,dc=corp,dc=example", map[string][]string{"cn": {"readers"}})
				}
			}
			result(id, 5, ldapSuccess)
		case 2:
			return
		}
	}
}

func (d *directory) client(t *testing.T, change func(*Provider)) *LDAP {
	t.Helper()
	p := Provider{Name: "corp", Kind: KindLDAP, URL: "ldap://" + d.ln.Addr().String(), BindDN: dirSvc, BindPassword: "env:KRINO_TEST_LDAP",
		UserBase: "ou=people,dc=corp,dc=example", GroupBase: "ou=groups,dc=corp,dc=example",
		Groups: map[string]Role{"cn=platform,ou=groups,dc=corp,dc=example": Admin, "Developers": User, "readers": Auditor}}
	if change != nil {
		change(&p)
	}
	t.Setenv("KRINO_TEST_LDAP", dirSvcPass)
	if err := p.check(func(r Role) bool { return r.BuiltIn() }); err != nil {
		t.Fatal(err)
	}
	l, err := NewLDAP(p)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func dirIn(l *LDAP, ctx context.Context, name, password string) (vouched, error) {
	id, err := l.SignIn(ctx, name, password)
	return roled(l.cfg, id, err)
}

func TestSigningInWithADirectoryAsksTheDirectory(t *testing.T) {
	d := newDirectory(t)
	l := d.client(t, nil)
	ctx := context.Background()

	// A group named on the person's own entry, matched whatever its capitals.
	id, err := dirIn(l, ctx, "Grace", "grace-directory-pass")
	if err != nil || len(id.Roles) != 1 || id.Roles[0] != Admin || id.Name != "grace" || id.Display != "Grace Hopper" || id.Email != "grace@corp.example" {
		t.Fatalf("%+v %v", id, err)
	}
	// Groups found by searching for them, matched by short name: both apply.
	id, err = dirIn(l, ctx, "alan", "alan-directory-pass")
	if err != nil || len(id.Roles) != 2 {
		t.Fatalf("%+v %v", id, err)
	}
	// Somebody the directory accepts, in no mapped group.
	if id, err = dirIn(l, ctx, "mallory", "mallory-directory-pass"); !errors.Is(err, ErrNoRole) || id.Name != "mallory" {
		t.Errorf("no mapped group: %+v %v", id, err)
	}
	// The password was checked by the directory, as the person, and the
	// service account's own password was never offered as theirs.
	if got := strings.Join(d.binds, " | "); !strings.Contains(got, "uid=grace,ou=people,dc=corp,dc=example") {
		t.Errorf("the directory was not asked to accept the person: %s", got)
	}

	for what, try := range map[string][2]string{
		"a wrong password":     {"grace", "not her password"},
		"an unknown name":      {"nobody", "whatever password"},
		"no password":          {"grace", ""},
		"no name":              {"", "grace-directory-pass"},
		"a name matching many": {"*", "grace-directory-pass"},
	} {
		if id, err := dirIn(l, ctx, try[0], try[1]); !errors.Is(err, ErrSignIn) || len(id.Roles) != 0 {
			t.Errorf("%s: signed in as %+v (%v)", what, id, err)
		}
	}
	// What somebody types is only ever compared with: it cannot become
	// part of the search. The directory saw it as a plain value.
	d.searches = nil
	if _, err := dirIn(l, ctx, "x)(uid=grace", "grace-directory-pass"); !errors.Is(err, ErrSignIn) {
		t.Errorf("a name written to change the search signed someone in: %v", err)
	}
	if len(d.searches) != 1 || !strings.HasSuffix(d.searches[0], "uid=x)(uid=grace") {
		t.Errorf("the directory was asked %q", d.searches)
	}

	if n, err := l.Check(ctx); err != nil || n != 3 {
		t.Errorf("checking the directory: %d people, %v", n, err)
	}
	// A wrong service password is found by the check, and signs nobody in.
	t.Setenv("KRINO_TEST_LDAP", "wrong")
	bad, err := NewLDAP(l.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Check(ctx); err == nil {
		t.Error("a wrong service password passed the check")
	}
	if _, err := dirIn(bad, ctx, "grace", "grace-directory-pass"); err == nil || errors.Is(err, ErrSignIn) {
		t.Errorf("with a wrong service password: %v", err)
	}
	// Everyone the directory accepts can be given a role.
	all := d.client(t, func(p *Provider) { p.Groups, p.Everyone = nil, Auditor })
	if id, err := dirIn(all, ctx, "mallory", "mallory-directory-pass"); err != nil || id.Roles[0] != Auditor {
		t.Errorf("everyone: %+v %v", id, err)
	}
}

func TestSearchFiltersAreReadAsWritten(t *testing.T) {
	for _, ok := range []string{
		"(uid=sam)", "(&(objectClass=person)(uid=sam))", "(|(uid=sam)(mail=sam@example.com))", "(!(uid=sam))",
		"(cn=*)", "(cn=sa*m*)", "(uid>=a)", "(uid<=z)", "(cn~=sam)", `(cn=a\28b\29)`,
		"(memberOf:1.2.840.113556.1.4.1941:=cn=g,dc=example,dc=com)", "(&(objectCategory=person)(sAMAccountName=sam))",
	} {
		if _, err := compileFilter(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "uid=sam", "(uid=sam", "(uid=sam))", "(=sam)", "(&(uid=sam)", "(uid)", `(cn=a\zz)`, "((uid=sam))"} {
		if _, err := compileFilter(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// The pieces of a filter are what the directory will see.
	f, _ := compileFilter("(&(objectClass=person)(uid=sam))")
	top, _, err := parseTLV(f)
	kids, _ := top.children()
	if err != nil || top.class != berContext || top.tag != 0 || len(kids) != 2 {
		t.Fatalf("%v %+v", err, top)
	}
	if attr, value := equals(kids[1]); attr != "uid" || value != "sam" {
		t.Errorf("%s=%s", attr, value)
	}
	if got := ldapEscape(`a*b(c)d\e` + "\x00"); got != `a\2ab\28c\29d\5ce\00` {
		t.Errorf("escaped as %s", got)
	}
	if leadingName("CN=Platform Team,OU=Groups,DC=example,DC=com") != "Platform Team" {
		t.Error("a group's short name was not read from its full one")
	}
}

func TestDirectoryMessagesAreReadHoweverLengthsAreWritten(t *testing.T) {
	short := ber(berUniversal, 4, false, []byte("hello"))
	long := []byte{0x04, 0x84, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'}
	for _, b := range [][]byte{short, long} {
		v, rest, err := parseTLV(b)
		if err != nil || string(v.value) != "hello" || len(rest) != 0 {
			t.Errorf("% x: %v %q", b, err, v.value)
		}
	}
	big := ber(berUniversal, 4, false, make([]byte, 70000))
	if v, _, err := parseTLV(big); err != nil || len(v.value) != 70000 {
		t.Errorf("a long value: %v", err)
	}
	for _, bad := range [][]byte{{}, {0x04}, {0x04, 0x05, 'h'}, {0x04, 0x85, 0, 0, 0, 0, 1, 'x'}, {0x04, 0x84, 0x7f, 0xff, 0xff, 0xff}, {0x1f, 0x01, 0x00}} {
		if _, _, err := parseTLV(bad); err == nil {
			t.Errorf("% x was accepted", bad)
		}
	}
	if n, ok := tlvOf(berNum(2, 300)).num(); !ok || n != 300 {
		t.Errorf("300 read back as %d", n)
	}
	if n, ok := tlvOf(berNum(2, 200)).num(); !ok || n != 200 {
		t.Errorf("200 read back as %d", n)
	}
}

func tlvOf(b []byte) tlv { v, _, _ := parseTLV(b); return v }

// A directory's groups can be listed, to choose which to follow, and a
// person looked up again without their password, which is how a change in
// the directory reaches someone already signed in.
func TestADirectorysGroupsAreListedAndPeopleLookedUpAgain(t *testing.T) {
	d := newDirectory(t)
	l := d.client(t, nil)
	ctx := context.Background()
	id, found, err := l.Lookup(ctx, "alan")
	if err != nil || !found || id.Display != "Alan Turing" || len(id.Groups) != 4 {
		t.Fatalf("%+v %v %v", id, found, err)
	}
	// Taken out of the directory: no longer found.
	delete(d.people, "uid=alan,ou=people,dc=corp,dc=example")
	if _, found, err := l.Lookup(ctx, "alan"); found || err != nil {
		t.Errorf("someone removed from the directory was still found: %v %v", found, err)
	}
	groups, more, err := l.Groups(ctx)
	if err != nil || more || len(groups) != 2 || groups[0].Name != "developers" || groups[0].ID != "cn=developers,ou=groups,dc=corp,dc=example" ||
		groups[0].Count != 2 || len(groups[0].Members) != 2 || groups[0].Members[0] != "alan" || groups[0].AtLeast {
		t.Fatalf("%+v %v %v", groups, more, err)
	}
	// A directory with more groups than it lists says so, and a group too
	// large to be handed back whole is counted as at least what came.
	d.large = true
	groups, more, err = l.Groups(ctx)
	if err != nil || !more || len(groups) != 3 || groups[1].Name != "everyone" || groups[1].Count != 2 || !groups[1].AtLeast {
		t.Fatalf("a large directory: %+v %v %v", groups, more, err)
	}
	d.large = false

	// An account the directory still has, but has turned off, is not found
	// again, so whoever is signed in with it does not go on holding what
	// its groups give. It does not sign in either.
	for what, off := range map[string]dirPerson{
		"disabled in Active Directory":         {uid: "grace", password: "grace-directory-pass", cn: "Grace Hopper", control: "514"},
		"locked in a 389 or FreeIPA directory": {uid: "grace", password: "grace-directory-pass", cn: "Grace Hopper", locked: "TRUE"},
	} {
		d.people["uid=grace,ou=people,dc=corp,dc=example"] = off
		if _, found, err := l.Lookup(ctx, "grace"); found || err != nil {
			t.Errorf("an account %s was still found: %v %v", what, found, err)
		}
		if _, err := l.SignIn(ctx, "grace", "grace-directory-pass"); !errors.Is(err, ErrSignIn) {
			t.Errorf("an account %s signed in: %v", what, err)
		}
	}
	// An ordinary account in Active Directory carries the same setting
	// without that bit, and is found.
	d.people["uid=grace,ou=people,dc=corp,dc=example"] = dirPerson{uid: "grace", password: "grace-directory-pass", cn: "Grace Hopper", control: "512", locked: "false"}
	if _, found, err := l.Lookup(ctx, "grace"); !found || err != nil {
		t.Errorf("an account that is not turned off was not found: %v %v", found, err)
	}
	// Someone used to Windows types DOMAIN\name. They are found by the name.
	if id, err := l.SignIn(ctx, `CORP\grace`, "grace-directory-pass"); err != nil || id.Display != "Grace Hopper" {
		t.Errorf(`signing in as CORP\grace: %+v %v`, id, err)
	}
	if _, found, err := l.Lookup(ctx, `corp\grace`); !found || err != nil {
		t.Errorf(`looking up corp\grace again: %v %v`, found, err)
	}
	if _, err := l.SignIn(ctx, `CORP\`, "grace-directory-pass"); !errors.Is(err, ErrSignIn) {
		t.Errorf("a domain and no name signed in: %v", err)
	}
	// With no place for groups given, the whole domain people are in is searched.
	wide := d.client(t, func(p *Provider) { p.GroupBase, p.GroupFilter = "", "" })
	if wide.groupBase() != "dc=corp,dc=example" {
		t.Errorf("groups are looked for under %q", wide.groupBase())
	}
}
