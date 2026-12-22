package access

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Sign-in with a directory: LDAP, which is also how Active Directory,
// FreeIPA, Red Hat Directory Server and OpenLDAP are asked.
//
// The person types their directory name and password into Krino's sign-in
// page. Krino finds their entry, then asks the directory to accept that
// entry's name with the password they typed. The directory decides; Krino
// never stores the password and never compares it itself. The connection
// is encrypted, with ldaps:// or StartTLS, unless the directory is on this
// machine.

const (
	ldapSuccess            = 0
	ldapSizeLimit          = 4
	ldapInvalidCredentials = 49
	ldapStartTLS           = "1.3.6.1.4.1.1466.20037"
	ldapTimeout            = 15 * time.Second
	ldapGroups             = 500
	// ldapListed is how many groups are listed for choosing from. It is
	// what Active Directory hands back for one search.
	ldapListed = 1000
)

// LDAP signs people in against one directory.
type LDAP struct {
	cfg      Provider
	password string
	tls      *tls.Config
	addr     string
	secure   bool // ldaps
}

// NewLDAP prepares sign-in against a directory.
func NewLDAP(p Provider) (*LDAP, error) {
	if p.Kind != KindLDAP {
		return nil, fmt.Errorf("%q is not a directory", p.Name)
	}
	u, err := url.Parse(p.URL)
	if err != nil {
		return nil, err
	}
	pw, err := secret(p.BindPassword)
	if err != nil {
		return nil, err
	}
	cfg, err := trust(p.CAFile)
	if err != nil {
		return nil, err
	}
	cfg.ServerName = u.Hostname()
	port := u.Port()
	if port == "" {
		port = map[string]string{"ldaps": "636", "ldap": "389"}[u.Scheme]
	}
	return &LDAP{cfg: p, password: pw, tls: cfg, addr: net.JoinHostPort(u.Hostname(), port), secure: u.Scheme == "ldaps"}, nil
}

// Name is the provider's short name.
func (l *LDAP) Name() string { return l.cfg.Name }

type ldapConn struct {
	c  net.Conn
	r  *bufio.Reader
	id int
	// more says the last search stopped at its limit with more to give.
	more bool
}

type ldapEntry struct {
	dn    string
	attrs map[string][]string
}

func (l *LDAP) connect(ctx context.Context) (*ldapConn, error) {
	d := net.Dialer{Timeout: ldapTimeout}
	raw, err := d.DialContext(ctx, "tcp", l.addr)
	if err != nil {
		return nil, fmt.Errorf("the directory could not be reached: %w", err)
	}
	_ = raw.SetDeadline(time.Now().Add(ldapTimeout))
	c := &ldapConn{c: raw, r: bufio.NewReader(raw)}
	secure := func() error {
		t := tls.Client(c.c, l.tls)
		if err := t.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("the directory's certificate was not accepted: %w", err)
		}
		c.c, c.r = t, bufio.NewReader(t)
		return nil
	}
	switch {
	case l.secure:
		err = secure()
	case l.cfg.StartTLS:
		var res tlv
		if res, err = c.ask(ber(berApplication, 23, true, ber(berContext, 0, false, []byte(ldapStartTLS))), 24); err == nil {
			if code, _ := resultCode(res); code != ldapSuccess {
				err = errors.New("the directory refused to encrypt the connection (StartTLS)")
			} else {
				err = secure()
			}
		}
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

func (c *ldapConn) close() {
	c.id++
	_, _ = c.c.Write(berSeq(berNum(2, c.id), ber(berApplication, 2, false)))
	_ = c.c.Close()
}

func (c *ldapConn) send(op []byte) error {
	c.id++
	_, err := c.c.Write(berSeq(berNum(2, c.id), op))
	return err
}

// next reads the next answer to the request just sent.
func (c *ldapConn) next() (tlv, error) {
	for {
		msg, err := readTLV(c.r)
		if err != nil {
			return tlv{}, fmt.Errorf("the directory stopped answering: %w", err)
		}
		parts, err := msg.children()
		if err != nil || len(parts) < 2 {
			return tlv{}, errBER
		}
		if id, ok := parts[0].num(); !ok || id != c.id {
			continue // an answer to something else, or a notice
		}
		if parts[1].class != berApplication {
			return tlv{}, errBER
		}
		return parts[1], nil
	}
}

func (c *ldapConn) ask(op []byte, want int) (tlv, error) {
	if err := c.send(op); err != nil {
		return tlv{}, err
	}
	res, err := c.next()
	if err == nil && res.tag != want {
		err = errBER
	}
	return res, err
}

// resultCode reads the outcome every answer starts with.
func resultCode(res tlv) (int, string) {
	parts, err := res.children()
	if err != nil || len(parts) < 3 {
		return -1, ""
	}
	code, ok := parts[0].num()
	if !ok {
		return -1, ""
	}
	return code, string(parts[2].value)
}

// bind asks the directory to accept a name and password.
func (c *ldapConn) bind(dn, password string) (int, error) {
	res, err := c.ask(ber(berApplication, 0, true, berNum(2, 3), berStr(dn), ber(berContext, 0, false, []byte(password))), 1)
	if err != nil {
		return -1, err
	}
	code, _ := resultCode(res)
	return code, nil
}

// search returns the entries under base that match a filter.
func (c *ldapConn) search(base, filter string, attrs []string, limit int) ([]ldapEntry, error) {
	f, err := compileFilter(filter)
	if err != nil {
		return nil, err
	}
	var names [][]byte
	for _, a := range attrs {
		names = append(names, berStr(a))
	}
	// Whole subtree, never following aliases, with a limit on how many.
	req := ber(berApplication, 3, true, berStr(base), berNum(10, 2), berNum(10, 0), berNum(2, limit), berNum(2, int(ldapTimeout.Seconds())), berBool(false), f, berSeq(names...))
	if err := c.send(req); err != nil {
		return nil, err
	}
	var out []ldapEntry
	for {
		res, err := c.next()
		if err != nil {
			return nil, err
		}
		switch res.tag {
		case 4: // an entry
			parts, err := res.children()
			if err != nil || len(parts) != 2 {
				return nil, errBER
			}
			e := ldapEntry{dn: string(parts[0].value), attrs: map[string][]string{}}
			list, err := parts[1].children()
			if err != nil {
				return nil, errBER
			}
			for _, a := range list {
				kv, err := a.children()
				if err != nil || len(kv) != 2 {
					return nil, errBER
				}
				vals, err := kv[1].children()
				if err != nil {
					return nil, errBER
				}
				name := strings.ToLower(string(kv[0].value))
				for _, v := range vals {
					e.attrs[name] = append(e.attrs[name], string(v.value))
				}
			}
			if len(out) < limit {
				out = append(out, e)
			}
		case 19: // a pointer to another directory, which is not followed
		case 5: // done
			code, why := resultCode(res)
			if code != ldapSuccess && code != ldapSizeLimit {
				return nil, fmt.Errorf("the directory refused the search (code %d): %s", code, clip(why))
			}
			c.more = code == ldapSizeLimit
			return out, nil
		default:
			return nil, errBER
		}
	}
}

// service connects and signs in as the account Krino looks people up with.
func (l *LDAP) service(ctx context.Context) (*ldapConn, error) {
	c, err := l.connect(ctx)
	if err != nil {
		return nil, err
	}
	if l.cfg.BindDN != "" {
		code, err := c.bind(l.cfg.BindDN, l.password)
		if err == nil && code != ldapSuccess {
			err = fmt.Errorf("the directory did not accept the account Krino looks people up with (code %d)", code)
		}
		if err != nil {
			c.close()
			return nil, err
		}
	}
	return c, nil
}

// Check reaches the directory, signs in as Krino's own account and looks
// where people are, to find a wrong setting before anybody tries to sign in.
func (l *LDAP) Check(ctx context.Context) (int, error) {
	c, err := l.service(ctx)
	if err != nil {
		return 0, err
	}
	defer c.close()
	found, err := c.search(l.cfg.UserBase, strings.ReplaceAll(l.cfg.UserFilter, "%s", "*"), []string{"1.1"}, 50)
	return len(found), err
}

// ldapEscape makes what somebody typed safe to put in a filter: it can
// only ever be compared with, never read as part of the filter.
func ldapEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' || c == '*' || c == '(' || c == ')' || c == 0 || c < 0x20:
			b.WriteString(`\` + hex.EncodeToString([]byte{c}))
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// leadingName is the name a directory entry is known by: the value of the
// first part of its full name, so cn=platform,ou=groups,... is platform.
func leadingName(dn string) string {
	first, _, _ := strings.Cut(dn, ",")
	if _, v, ok := strings.Cut(first, "="); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// find looks a person up by the name they sign in with. Exactly one entry
// must match, or it is nobody.
func (l *LDAP) find(svc *ldapConn, name string) (ldapEntry, bool, error) {
	// People used to Windows type DOMAIN\name. The directory knows them by
	// the name alone; if that name is two people, neither is found.
	if _, after, ok := strings.Cut(name, `\`); ok && after != "" {
		name = after
	}
	found, err := svc.search(l.cfg.UserBase, strings.ReplaceAll(l.cfg.UserFilter, "%s", ldapEscape(name)),
		[]string{"cn", "displayName", "mail", "memberOf", "userAccountControl", "nsAccountLock"}, 2)
	if err != nil || len(found) != 1 || found[0].dn == "" {
		return ldapEntry{}, false, err
	}
	return found[0], true, nil
}

// stopped reports whether the directory still has an entry but has turned
// the account off: disabled in Active Directory, or locked by an
// administrator in a 389 or FreeIPA directory. Such a person is still
// there to be found, and must not go on holding what their groups give.
func stopped(e ldapEntry) bool {
	if v := e.attrs["useraccountcontrol"]; len(v) > 0 {
		if n, err := strconv.ParseInt(strings.TrimSpace(v[0]), 10, 64); err == nil && n&2 != 0 {
			return true
		}
	}
	if v := e.attrs["nsaccountlock"]; len(v) > 0 && strings.EqualFold(strings.TrimSpace(v[0]), "true") {
		return true
	}
	return false
}

// identity reads who an entry is, and the groups they are in now.
func (l *LDAP) identity(svc *ldapConn, name string, who ldapEntry) (Identity, error) {
	id := Identity{Subject: who.dn, Name: strings.ToLower(name)}
	first := func(attr string) string {
		if v := who.attrs[attr]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	if id.Display = first("displayname"); id.Display == "" {
		id.Display = first("cn")
	}
	id.Email = strings.ToLower(strings.TrimSpace(first("mail")))
	group := func(dn, cn string) {
		if len(id.Groups) >= 2*ldapGroups {
			return
		}
		id.Groups = append(id.Groups, dn)
		if cn == "" {
			cn = leadingName(dn)
		}
		if cn != "" {
			id.Groups = append(id.Groups, cn)
		}
	}
	for _, dn := range who.attrs["memberof"] {
		group(dn, "")
	}
	if l.cfg.GroupFilter != "" {
		groups, err := svc.search(l.cfg.GroupBase, strings.ReplaceAll(l.cfg.GroupFilter, "%s", ldapEscape(who.dn)), []string{"cn"}, ldapGroups)
		if err != nil {
			return Identity{}, err
		}
		for _, g := range groups {
			cn := ""
			if v := g.attrs["cn"]; len(v) > 0 {
				cn = v[0]
			}
			group(g.dn, cn)
		}
	}
	return id, nil
}

// SignIn checks a name and password with the directory. A wrong name or
// password is ErrSignIn, whichever it was.
func (l *LDAP) SignIn(ctx context.Context, name, password string) (Identity, error) {
	name = strings.TrimSpace(name)
	// A directory accepts an empty password as "nobody in particular"
	// and says yes. That must never count as signing in.
	if name == "" || len(name) > 256 || password == "" || len(password) > 1024 {
		return Identity{}, ErrSignIn
	}
	ctx, cancel := context.WithTimeout(ctx, 2*ldapTimeout)
	defer cancel()
	svc, err := l.service(ctx)
	if err != nil {
		return Identity{}, err
	}
	defer svc.close()
	who, ok, err := l.find(svc, name)
	if err != nil {
		return Identity{}, err
	}
	if !ok || stopped(who) {
		return Identity{}, ErrSignIn
	}
	// The directory decides whether the password is right, on a
	// connection of its own so Krino's account stays signed in here.
	own, err := l.connect(ctx)
	if err != nil {
		return Identity{}, err
	}
	code, err := own.bind(who.dn, password)
	own.close()
	if err != nil {
		return Identity{}, err
	}
	if code != ldapSuccess {
		if code == ldapInvalidCredentials {
			return Identity{}, ErrSignIn
		}
		// Locked, expired, or not allowed to sign in from here.
		return Identity{}, fmt.Errorf("%w (the directory refused, code %d)", ErrSignIn, code)
	}
	return l.identity(svc, name, who)
}

// Lookup reads who someone is now, without their password: whether the
// directory still has them, and the groups they are in. It is how a change
// in the directory reaches someone who is already signed in.
func (l *LDAP) Lookup(ctx context.Context, name string) (Identity, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*ldapTimeout)
	defer cancel()
	svc, err := l.service(ctx)
	if err != nil {
		return Identity{}, false, err
	}
	defer svc.close()
	who, ok, err := l.find(svc, name)
	if err != nil || !ok || stopped(who) {
		return Identity{}, false, err
	}
	id, err := l.identity(svc, name, who)
	return id, err == nil, err
}

// DirectoryGroup is a group as the directory has it.
type DirectoryGroup struct {
	// ID is the group's full name in the directory, which is what a Krino
	// group follows.
	ID    string `json:"id"`
	Name  string `json:"name"`
	About string `json:"about,omitempty"`
	// Members are the names of some of its members, and Count how many
	// there are. AtLeast says the directory gave only the first part of a
	// very large group, so there are more than Count.
	Members []string `json:"members"`
	Count   int      `json:"count"`
	AtLeast bool     `json:"at_least,omitempty"`
}

// DomainOf is the domain a place in a directory belongs to: the dc= parts
// of its name. It is where groups are looked for unless told otherwise.
func DomainOf(base string) string {
	parts := strings.Split(base, ",")
	for i, p := range parts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "dc=") {
			return strings.TrimSpace(strings.Join(parts[i:], ","))
		}
	}
	return base
}

// groupBase is where groups are looked for: where the settings say, or
// else the whole of the domain people are in.
func (l *LDAP) groupBase() string {
	if l.cfg.GroupBase != "" {
		return l.cfg.GroupBase
	}
	return DomainOf(l.cfg.UserBase)
}

// Groups lists the groups in the directory, for choosing which to follow.
// more is true when the directory has more groups than are listed.
func (l *LDAP) Groups(ctx context.Context) (list []DirectoryGroup, more bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*ldapTimeout)
	defer cancel()
	svc, err := l.service(ctx)
	if err != nil {
		return nil, false, err
	}
	defer svc.close()
	found, err := svc.search(l.groupBase(), "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=group)(objectClass=posixGroup))",
		[]string{"cn", "description", "member", "uniqueMember", "memberUid"}, ldapListed)
	if err != nil {
		return nil, false, err
	}
	more = svc.more
	out := make([]DirectoryGroup, 0, len(found))
	for _, e := range found {
		g := DirectoryGroup{ID: e.dn, Name: leadingName(e.dn), Members: []string{}}
		if v := e.attrs["cn"]; len(v) > 0 {
			g.Name = v[0]
		}
		if v := e.attrs["description"]; len(v) > 0 {
			g.About = clip(v[0])
		}
		// Active Directory hands back a very large group a part at a
		// time, under a name such as member;range=0-1499.
		for attr, values := range e.attrs {
			kind, ranged, _ := strings.Cut(attr, ";")
			if kind != "member" && kind != "uniquemember" && kind != "memberuid" {
				continue
			}
			g.AtLeast = g.AtLeast || strings.HasPrefix(ranged, "range=")
			for _, m := range values {
				g.Count++
				if len(g.Members) < 50 {
					name := m
					if kind != "memberuid" {
						name = leadingName(m)
					}
					if name != "" {
						g.Members = append(g.Members, name)
					}
				}
			}
		}
		sort.Strings(g.Members)
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, more, nil
}

// compileFilter turns a search filter as people write it, such as
// (&(objectClass=person)(uid=sam)), into what is sent to the directory.
func compileFilter(s string) ([]byte, error) {
	out, rest, err := filterAt(strings.TrimSpace(s), 0)
	if err == nil && rest != "" {
		err = errors.New("there is something after its closing bracket")
	}
	if err != nil {
		return nil, fmt.Errorf("%q is not a filter: %w", s, err)
	}
	return out, nil
}

func filterValue(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return nil, errors.New("a backslash is followed by two hex digits")
		}
		b, err := hex.DecodeString(s[i+1 : i+3])
		if err != nil {
			return nil, errors.New("a backslash is followed by two hex digits")
		}
		out = append(out, b[0])
		i += 2
	}
	return out, nil
}

func filterAt(s string, depth int) ([]byte, string, error) {
	if depth > 20 {
		return nil, "", errors.New("it is nested too deeply")
	}
	if !strings.HasPrefix(s, "(") {
		return nil, "", errors.New("it starts with an opening bracket")
	}
	s = s[1:]
	if s == "" {
		return nil, "", errors.New("it ends early")
	}
	switch s[0] {
	case '&', '|':
		tag := map[byte]int{'&': 0, '|': 1}[s[0]]
		s = s[1:]
		var parts [][]byte
		for strings.HasPrefix(s, "(") {
			var part []byte
			var err error
			if part, s, err = filterAt(s, depth+1); err != nil {
				return nil, "", err
			}
			parts = append(parts, part)
		}
		if !strings.HasPrefix(s, ")") {
			return nil, "", errors.New("a bracket is not closed")
		}
		return ber(berContext, tag, true, parts...), s[1:], nil
	case '!':
		inner, rest, err := filterAt(s[1:], depth+1)
		if err != nil {
			return nil, "", err
		}
		if !strings.HasPrefix(rest, ")") {
			return nil, "", errors.New("a bracket is not closed")
		}
		return ber(berContext, 2, true, inner), rest[1:], nil
	}
	end := strings.IndexByte(s, ')')
	if end < 0 || strings.ContainsRune(s[:end], '(') {
		return nil, "", errors.New("a bracket is not closed")
	}
	item, rest := s[:end], s[end+1:]
	eq := strings.IndexByte(item, '=')
	if eq <= 0 {
		return nil, "", errors.New("a test is written name=value")
	}
	attr, value := item[:eq], item[eq+1:]
	tag := 3
	switch attr[len(attr)-1] {
	case '~':
		tag, attr = 8, attr[:len(attr)-1]
	case '>':
		tag, attr = 5, attr[:len(attr)-1]
	case '<':
		tag, attr = 6, attr[:len(attr)-1]
	case ':':
		// attr:rule:=value, as Active Directory uses for nested groups.
		var parts [][]byte
		bits := strings.Split(attr[:len(attr)-1], ":")
		dn := false
		if len(bits) > 1 && bits[1] == "dn" {
			dn, bits = true, append(bits[:1], bits[2:]...)
		}
		if len(bits) > 2 || bits[0] == "" && len(bits) < 2 {
			return nil, "", errors.New("a matching rule is written name:rule:=value")
		}
		if len(bits) == 2 {
			parts = append(parts, ber(berContext, 1, false, []byte(bits[1])))
		}
		if bits[0] != "" {
			parts = append(parts, ber(berContext, 2, false, []byte(bits[0])))
		}
		v, err := filterValue(value)
		if err != nil {
			return nil, "", err
		}
		parts = append(parts, ber(berContext, 3, false, v))
		if dn {
			parts = append(parts, ber(berContext, 4, false, []byte{0xff}))
		}
		return ber(berContext, 9, true, parts...), rest, nil
	}
	if attr == "" || strings.ContainsAny(attr, " ()*\\") {
		return nil, "", errors.New("a test is written name=value")
	}
	switch {
	case tag == 3 && value == "*":
		return ber(berContext, 7, false, []byte(attr)), rest, nil
	case tag == 3 && strings.Contains(value, "*"):
		pieces := strings.Split(value, "*")
		var subs [][]byte
		for i, piece := range pieces {
			if piece == "" {
				continue
			}
			v, err := filterValue(piece)
			if err != nil {
				return nil, "", err
			}
			where := 1
			if i == 0 {
				where = 0
			} else if i == len(pieces)-1 {
				where = 2
			}
			subs = append(subs, ber(berContext, where, false, v))
		}
		return ber(berContext, 4, true, berStr(attr), berSeq(subs...)), rest, nil
	}
	v, err := filterValue(value)
	if err != nil {
		return nil, "", err
	}
	return ber(berContext, tag, true, berStr(attr), ber(berUniversal, 4, false, v)), rest, nil
}
