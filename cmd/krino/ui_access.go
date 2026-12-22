package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/access"
)

// Who may do what in the console.
//
// Every address the console answers is listed in routes with the permission
// it needs. A request is matched to its route, the person is worked out from
// their session, and the request goes no further unless their role holds
// that permission. Pages hide what a role cannot do, but that is a
// courtesy: this file is where it is refused.

//go:embed ui_signin.html
var uiSignIn []byte

const (
	uiAccessFile   = "access.json"
	uiActivityFile = "activity.log"
	// uiFileMax is the largest saved file handed over as a download.
	uiFileMax = 512 << 20
)

// uiRoute is one address the console answers.
type uiRoute struct {
	pattern string
	// open routes are answered before anyone has signed in.
	open bool
	// needs is the permission a signed-in person must hold. Empty, on a
	// route that is not open, means anyone signed in.
	needs access.Permission
	// early routes are answered for someone who still has to replace a
	// password somebody else chose.
	early bool
	h     http.HandlerFunc
}

func (s *uiServer) routes() []uiRoute {
	return []uiRoute{
		{pattern: "GET /sign-in", open: true, h: s.signInPage},
		{pattern: "GET /auth/options", open: true, h: s.signInOptions},
		{pattern: "POST /auth/sign-in", open: true, h: s.signInAccount},
		{pattern: "GET /auth/provider", open: true, h: s.providerBegin},
		{pattern: "GET /auth/provider/return", open: true, h: s.providerReturn},
		{pattern: "POST /auth/sign-out", early: true, h: s.signOut},
		{pattern: "POST /auth/password", early: true, h: s.changePassword},

		{pattern: "GET /{$}", h: s.home},
		{pattern: "GET /api/state", h: s.state},
		{pattern: "GET /api/scans.csv", needs: access.ReadReports, h: s.scansCSV},
		{pattern: "POST /api/scans", needs: access.Scan, h: s.start},
		{pattern: "POST /api/scans/{id}/cancel", needs: access.Scan, h: s.cancel},
		{pattern: "GET /scan/{id}/{$}", needs: access.ReadReports, h: s.report},
		{pattern: "GET /scan/{id}/download/{file}", needs: access.ReadReports, h: s.download},
		{pattern: "POST /scan/{id}/ask", needs: access.ReadReports, h: s.ask},
		{pattern: "POST /scan/{id}/fix", needs: access.Fix, h: s.fix},
		{pattern: "GET /scan/{id}/fix/{rank}", needs: access.ReadReports, h: s.fixStatus},
		{pattern: "GET /scan/{id}/fixes", needs: access.ReadReports, h: s.fixStatus},

		{pattern: "GET /api/connections", needs: access.Connect, h: s.connections},
		{pattern: "POST /api/connections", needs: access.Connect, h: s.connect},
		{pattern: "POST /api/connections/{name}/check", needs: access.Connect, h: s.checkConnection},
		{pattern: "POST /api/connections/{name}/remove", needs: access.Connect, h: s.disconnect},

		{pattern: "GET /api/people", needs: access.ManagePeople, h: s.people},
		{pattern: "POST /api/people", needs: access.ManagePeople, h: s.addPerson},
		{pattern: "POST /api/people/{name}", needs: access.ManagePeople, h: s.changePerson},
		{pattern: "POST /api/people/{name}/remove", needs: access.ManagePeople, h: s.removePerson},

		{pattern: "GET /api/activity", needs: access.ReadActivity, h: s.recent},
		{pattern: "GET /api/activity.csv", needs: access.ReadActivity, h: s.recent},
	}
}

// openAccess reads who may sign in, and prepares sign-in through the
// identity provider when one is set.
func (s *uiServer) openAccess(scheme, host, port string) error {
	s.acc = &access.Store{Path: filepath.Join(s.opt.dir, uiAccessFile)}
	s.sessions, s.limiter = access.NewSessions(), access.NewLimiter()
	s.activity = &access.Activity{Path: filepath.Join(s.opt.dir, uiActivityFile)}
	var err error
	if s.shared, err = s.acc.InUse(); err != nil || !s.shared {
		return err
	}
	p, err := s.acc.Provider()
	if err != nil || p == nil {
		return err
	}
	back := scheme + "://" + net.JoinHostPort(host, port)
	if s.opt.public != nil {
		back = scheme + "://" + s.opt.public.Host
	}
	if s.signin, err = access.NewSignIn(*p, back+"/auth/provider/return"); err != nil {
		return fmt.Errorf("sign-in through the identity provider is not set up correctly: %w", err)
	}
	return nil
}

type uiWho struct{}

type uiSession struct {
	access.Session
	// id is the value the browser holds, kept to end or change the session.
	id string
}

// who is the person a request was made by, once it has passed the guard.
func who(r *http.Request) access.Session {
	v, _ := r.Context().Value(uiWho{}).(uiSession)
	return v.Session
}

func sessionID(r *http.Request) string {
	v, _ := r.Context().Value(uiWho{}).(uiSession)
	return v.id
}

// session works out who a request is from. Started for one person, that is
// whoever holds the key Krino printed, and they may do everything: they are
// the person the console runs as. Shared, it is whoever signed in.
func (s *uiServer) session(r *http.Request) (uiSession, bool) {
	if !s.shared {
		c, err := r.Cookie(uiCookie)
		if err != nil || !s.allowed(c.Value) {
			return uiSession{}, false
		}
		return uiSession{Session: access.Session{Name: s.user, Role: access.Admin, Source: "local"}}, true
	}
	c, err := r.Cookie(s.sessionCookie())
	if err != nil {
		return uiSession{}, false
	}
	sess, ok := s.sessions.Get(c.Value)
	if ok && sess.Source == "account" {
		// The account is looked at again each time: someone removed,
		// stopped or given another role is not left as they were.
		role, still := s.acc.Still(sess.Name)
		if !still {
			s.sessions.End(c.Value)
			return uiSession{}, false
		}
		sess.Role = role
	}
	return uiSession{Session: sess, id: c.Value}, ok
}

// page reports whether a request is a browser opening a page, as against
// one of the console's own pages asking for data.
func page(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get("X-Krino-Console") == "" && !strings.HasPrefix(r.URL.Path, "/api/")
}

func (s *uiServer) handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		mux.Handle(rt.pattern, s.guard(rt))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if s.secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		// A page on another site can make a browser send requests here
		// under a name it controls. Only this address is answered.
		if !s.hosts[r.Host] {
			http.Error(w, "not served under this name", http.StatusForbidden)
			return
		}
		// Started for one person, the address Krino printed carries the
		// key once. It is traded for a cookie this browser alone holds,
		// and dropped from the address so it is not left in the history.
		// Once people sign in, that key opens nothing.
		if t := r.URL.Query().Get("t"); !s.shared && t != "" && r.Method == http.MethodGet && r.URL.Path == "/" {
			if !s.allowed(t) {
				http.Error(w, "Open the full address Krino printed, including the part after ?t=", http.StatusForbidden)
				return
			}
			setSession(w, s.token)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet {
			// Anything that changes something must come from the
			// console's own page, as JSON, and say so. Another site
			// cannot make a browser send that.
			if o := r.Header.Get("Origin"); !s.origins[o] || r.Header.Get("X-Krino-Console") != "1" {
				s.refuse(w, http.StatusForbidden, "That request did not come from the console's own page.")
				return
			}
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
				s.refuse(w, http.StatusUnsupportedMediaType, "Requests are sent as JSON.")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// guard is the one place a request is let through or refused.
func (s *uiServer) guard(rt uiRoute) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.session(r)
		if ok {
			r = r.WithContext(context.WithValue(r.Context(), uiWho{}, sess))
		}
		if rt.open {
			rt.h(w, r)
			return
		}
		switch {
		case !ok && !s.shared:
			http.Error(w, "Open the full address Krino printed when the console started, including the part after ?t=", http.StatusForbidden)
		case !ok && page(r):
			http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		case !ok:
			s.reply(w, http.StatusUnauthorized, map[string]any{"error": "You are signed out. Sign in again.", "sign_in": true})
		case sess.MustChange && !rt.early && page(r):
			http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		case sess.MustChange && !rt.early:
			s.reply(w, http.StatusForbidden, map[string]any{"error": "Choose your own password first.", "sign_in": true})
		case rt.needs != "" && !sess.Can(rt.needs):
			s.note(r, "tried to "+rt.needs.Doing(), "", "refused", "not allowed for "+sess.Role.Label())
			s.refuse(w, http.StatusForbidden, "Your role, "+sess.Role.Label()+", does not allow that.")
		default:
			rt.h(w, r)
		}
	})
}

// from is the address a request came from. A proxy in front is believed
// about that only when the console was told there is one.
func (s *uiServer) from(r *http.Request) string {
	if s.opt.proxied {
		if all := r.Header.Values("X-Forwarded-For"); len(all) > 0 {
			parts := strings.Split(all[len(all)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// note adds to the record of who did what. It reports whether it could:
// something that changes things is not done unrecorded.
func (s *uiServer) note(r *http.Request, action, target, outcome, detail string) bool {
	sess := who(r)
	return s.noteAs(r, sess.Name, sess.Role, action, target, outcome, detail)
}

func (s *uiServer) noteAs(r *http.Request, name string, role access.Role, action, target, outcome, detail string) bool {
	err := s.activity.Record(access.Event{Who: name, Role: role, Action: action, Target: target, Outcome: outcome, Detail: detail, From: s.from(r)})
	if err != nil {
		fmt.Fprintf(s.log, "the record of who did what could not be written: %v\n", err)
	}
	return err == nil
}

// uiMe is the signed-in person, as a page needs to know them.
type uiMe struct {
	Name    string          `json:"name"`
	Display string          `json:"display,omitempty"`
	Role    string          `json:"role"`
	Label   string          `json:"role_label"`
	Source  string          `json:"source"`
	Can     map[string]bool `json:"can"`
}

func (s *uiServer) me(sess access.Session) uiMe {
	m := uiMe{Name: sess.Name, Display: sess.Display, Role: string(sess.Role), Label: sess.Role.Label(), Source: sess.Source, Can: map[string]bool{}}
	for _, p := range access.Permissions {
		m.Can[string(p)] = sess.Can(p)
	}
	return m
}

func (s *uiServer) read(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, uiBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read that request.")
		return false
	}
	return true
}

func (s *uiServer) signInPage(w http.ResponseWriter, r *http.Request) {
	if !s.shared {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(uiSignIn)
}

// signInOptions tells the sign-in page what to offer, and whether this
// browser is already part-way through.
func (s *uiServer) signInOptions(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"shared": s.shared}
	if s.signin != nil {
		out["provider"] = s.signin.Label()
	}
	if all, err := s.acc.Accounts(); err == nil {
		out["accounts"] = len(all) > 0
	}
	if sess, ok := s.session(r); ok && s.shared {
		out["name"], out["must_change"] = sess.Name, sess.MustChange
	}
	s.reply(w, http.StatusOK, out)
}

func minutes(d time.Duration) string {
	if m := int(d.Minutes() + 0.99); m > 1 {
		return strconv.Itoa(m) + " minutes"
	}
	return "a minute"
}

func (s *uiServer) signInAccount(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !s.read(w, r, &in) {
		return
	}
	if !s.shared {
		s.refuse(w, http.StatusNotFound, "Sign-in is not set up.")
		return
	}
	name, from := strings.ToLower(strings.TrimSpace(in.Name)), s.from(r)
	if len(name) > 64 {
		name = name[:64]
	}
	// Guessing is slowed for the name being guessed and for the address
	// doing the guessing, before the password is looked at.
	if wait := max(s.limiter.Wait("name:"+name), s.limiter.Wait("from:"+from)); wait > 0 {
		s.noteAs(r, name, "", "tried to sign in", "", "refused", "too many wrong tries")
		s.refuse(w, http.StatusTooManyRequests, "Too many wrong tries. Try again in "+minutes(wait)+".")
		return
	}
	a, err := s.acc.Verify(name, in.Password)
	if errors.Is(err, access.ErrSignIn) {
		s.limiter.Fail("name:"+name, 5)
		s.limiter.Fail("from:"+from, 30)
		s.noteAs(r, name, "", "tried to sign in", "", "refused", "wrong name or password")
		s.refuse(w, http.StatusUnauthorized, "That name and password do not match an account.")
		return
	}
	if err != nil {
		fmt.Fprintf(s.log, "sign-in could not be checked: %v\n", err)
		s.refuse(w, http.StatusInternalServerError, "Krino could not check that. Whoever runs it should look at its output.")
		return
	}
	s.limiter.Clear("name:" + name)
	s.begin(w, r, access.Session{Name: a.Name, Role: a.Role, Source: "account", MustChange: a.MustChange}, false)
}

// begin signs someone in. Signing in again gives a fresh session: whatever
// value the browser held before is not kept.
func (s *uiServer) begin(w http.ResponseWriter, r *http.Request, sess access.Session, redirect bool) {
	if c, err := r.Cookie(s.sessionCookie()); err == nil {
		s.sessions.End(c.Value)
	}
	id, err := s.sessions.Start(sess)
	if err != nil || !s.noteAs(r, sess.Name, sess.Role, "signed in", "", "ok", sess.Source) {
		if err == nil {
			s.sessions.End(id)
		}
		if redirect {
			http.Redirect(w, r, "/sign-in?why=provider", http.StatusSeeOther)
			return
		}
		s.refuse(w, http.StatusInternalServerError, "Krino could not sign you in. Whoever runs it should look at its output.")
		return
	}
	setSignedIn(w, s.sessionCookie(), id, s.secure)
	if redirect {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"name": sess.Name, "must_change": sess.MustChange})
}

func (s *uiServer) sessionCookie() string {
	if s.secure {
		// A name browsers accept only from this exact site, over HTTPS.
		return "__Host-krino_session"
	}
	return "krino_session"
}

func (s *uiServer) signOut(w http.ResponseWriter, r *http.Request) {
	if s.shared {
		s.sessions.End(sessionID(r))
		clearCookie(w, s.sessionCookie(), "/", s.secure)
		s.note(r, "signed out", "", "ok", "")
	}
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *uiServer) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !s.read(w, r, &in) {
		return
	}
	sess := who(r)
	if sess.Source != "account" {
		s.refuse(w, http.StatusConflict, "Your password is kept by your organisation's sign-in, not by Krino. Change it there.")
		return
	}
	if wait := s.limiter.Wait("name:" + sess.Name); wait > 0 {
		s.refuse(w, http.StatusTooManyRequests, "Too many wrong tries. Try again in "+minutes(wait)+".")
		return
	}
	if _, err := s.acc.Verify(sess.Name, in.Current); err != nil {
		s.limiter.Fail("name:"+sess.Name, 5)
		s.note(r, "changed their password", "", "refused", "wrong current password")
		s.refuse(w, http.StatusForbidden, "The current password is not right.")
		return
	}
	if err := s.acc.SetPassword(sess.Name, in.New, false); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	// Anywhere else this person is signed in is signed out.
	s.sessions.Changed(sessionID(r))
	s.sessions.EndFor(sess.Name, "account", sessionID(r))
	s.note(r, "changed their password", "", "ok", "")
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}

const uiBinding = "krino_signin"

func (s *uiServer) providerBegin(w http.ResponseWriter, r *http.Request) {
	if s.signin == nil {
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	addr, binding, err := s.signin.Begin(r.Context())
	if err != nil {
		fmt.Fprintf(s.log, "sign-in through the provider could not start: %v\n", err)
		http.Redirect(w, r, "/sign-in?why=unreachable", http.StatusSeeOther)
		return
	}
	setBinding(w, uiBinding, binding, s.secure)
	http.Redirect(w, r, addr, http.StatusSeeOther)
}

func (s *uiServer) providerReturn(w http.ResponseWriter, r *http.Request) {
	if s.signin == nil {
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	binding := ""
	if c, err := r.Cookie(uiBinding); err == nil {
		binding = c.Value
	}
	clearCookie(w, uiBinding, "/auth/", s.secure)
	q := r.URL.Query()
	if q.Get("error") != "" {
		// The person backed out at the provider, or it refused them.
		s.noteAs(r, "", "", "tried to sign in", "", "refused", "the provider did not sign them in")
		http.Redirect(w, r, "/sign-in?why=declined", http.StatusSeeOther)
		return
	}
	id, err := s.signin.Finish(r.Context(), q.Get("state"), q.Get("code"), binding)
	switch {
	case errors.Is(err, access.ErrNoRole):
		s.noteAs(r, id.Name, "", "tried to sign in", "", "refused", "signed in at the provider, with no role in Krino")
		http.Redirect(w, r, "/sign-in?why=norole", http.StatusSeeOther)
	case err != nil:
		fmt.Fprintf(s.log, "sign-in through the provider: %v\n", err)
		s.noteAs(r, "", "", "tried to sign in", "", "refused", "the provider's answer was not accepted")
		http.Redirect(w, r, "/sign-in?why=provider", http.StatusSeeOther)
	default:
		s.begin(w, r, access.Session{Name: id.Name, Display: id.Display, Role: id.Role, Source: "provider"}, true)
	}
}

// people lists who can sign in, for an administrator.
func (s *uiServer) people(w http.ResponseWriter, _ *http.Request) {
	type role struct {
		Role    string   `json:"role"`
		Label   string   `json:"label"`
		Summary string   `json:"summary"`
		Can     []string `json:"can"`
	}
	out := struct {
		Shared   bool             `json:"shared"`
		Accounts []access.Account `json:"accounts"`
		Roles    []role           `json:"roles"`
		Provider any              `json:"provider,omitempty"`
	}{Shared: s.shared, Accounts: []access.Account{}}
	for _, r := range access.Roles {
		var can []string
		for _, p := range r.Granted() {
			can = append(can, string(p))
		}
		out.Roles = append(out.Roles, role{string(r), r.Label(), r.Summary(), can})
	}
	all, err := s.acc.Accounts()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The accounts could not be read.")
		return
	}
	if all != nil {
		out.Accounts = all
	}
	if p, err := s.acc.Provider(); err == nil && p != nil {
		// What the provider maps is shown; how Krino reaches it is not.
		out.Provider = map[string]any{"label": p.Label, "issuer": p.Issuer, "groups": p.Groups, "people": p.People, "groups_claim": p.GroupsClaim}
	}
	s.reply(w, http.StatusOK, out)
}

func (s *uiServer) addPerson(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if !s.read(w, r, &in) {
		return
	}
	if !s.shared {
		s.refuse(w, http.StatusConflict, "This console was started for one person. Whoever runs it adds the first account with: krino ui user add NAME --role admin")
		return
	}
	name, err := access.CleanName(in.Name)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	// The password is one Krino makes up, shown once to the administrator
	// to pass on, and replaced by the person the first time they sign in.
	password := access.TemporaryPassword()
	if err := s.acc.Add(name, access.Role(in.Role), password, true); err != nil {
		s.note(r, "added a person", name, "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	s.note(r, "added a person", name, "ok", "as "+access.Role(in.Role).Label())
	s.reply(w, http.StatusOK, map[string]string{"name": name, "password": password})
}

func (s *uiServer) changePerson(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Role     string `json:"role,omitempty"`
		Disabled *bool  `json:"disabled,omitempty"`
		Reset    bool   `json:"reset,omitempty"`
	}
	if !s.read(w, r, &in) {
		return
	}
	name, sess := r.PathValue("name"), who(r)
	if name == sess.Name && sess.Source == "account" && !in.Reset {
		s.refuse(w, http.StatusConflict, "Another administrator changes your own role. That way nobody locks themselves out by accident.")
		return
	}
	out := map[string]string{"name": name}
	var err error
	what, detail := "", ""
	switch {
	case in.Role != "":
		what, detail = "changed a role", "to "+access.Role(in.Role).Label()
		err = s.acc.SetRole(name, access.Role(in.Role))
	case in.Disabled != nil:
		what = "let a person sign in again"
		if *in.Disabled {
			what = "stopped a person signing in"
		}
		err = s.acc.SetDisabled(name, *in.Disabled)
	case in.Reset:
		what = "reset a password"
		out["password"] = access.TemporaryPassword()
		err = s.acc.SetPassword(name, out["password"], true)
	default:
		s.refuse(w, http.StatusBadRequest, "Nothing to change.")
		return
	}
	if err != nil {
		s.note(r, what, name, "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	// The change applies now, not when their session happens to end.
	s.sessions.EndFor(name, "account", "")
	s.note(r, what, name, "ok", detail)
	s.reply(w, http.StatusOK, out)
}

func (s *uiServer) removePerson(w http.ResponseWriter, r *http.Request) {
	name, sess := r.PathValue("name"), who(r)
	if name == sess.Name && sess.Source == "account" {
		s.refuse(w, http.StatusConflict, "Another administrator removes your account.")
		return
	}
	if err := s.acc.Remove(name); err != nil {
		s.note(r, "removed a person", name, "failed", err.Error())
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	s.sessions.EndFor(name, "account", "")
	s.note(r, "removed a person", name, "ok", "")
	s.reply(w, http.StatusOK, map[string]bool{"ok": true})
}

// recent is the record of who did what, for an administrator or an auditor.
func (s *uiServer) recent(w http.ResponseWriter, r *http.Request) {
	asFile := strings.HasSuffix(r.URL.Path, ".csv")
	n := 300
	if asFile {
		n = 20000
	}
	events, err := s.activity.Recent(n)
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "The record could not be read.")
		return
	}
	if !asFile {
		if events == nil {
			events = []access.Event{}
		}
		s.reply(w, http.StatusOK, map[string]any{"events": events})
		return
	}
	s.note(r, "downloaded the activity record", "", "ok", "")
	var b bytes.Buffer
	c := csv.NewWriter(&b)
	_ = c.Write([]string{"time", "who", "role", "action", "target", "outcome", "detail", "from"})
	for _, e := range events {
		_ = c.Write(cells(e.Time.Format(time.RFC3339), e.Who, string(e.Role), e.Action, e.Target, e.Outcome, e.Detail, e.From))
	}
	c.Flush()
	sendFile(w, "krino-activity.csv", "text/csv; charset=utf-8", b.Bytes())
}

// cells makes text safe to open in a spreadsheet: a value that would be
// read as a formula is made plain text.
func cells(in ...string) []string {
	for i, v := range in {
		if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
			in[i] = "'" + v
		}
	}
	return in
}

func sendFile(w http.ResponseWriter, name, kind string, data []byte) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	_, _ = w.Write(data)
}

// scansCSV is the list of scans as a file, for a compliance record.
func (s *uiServer) scansCSV(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	c := csv.NewWriter(&b)
	_ = c.Write([]string{"scanned", "kind", "state", "asked_by", "asked_at", "finished_at", "result", "fix_now", "fix_soon", "routine", "watch", "no_action", "parts_not_read"})
	s.mu.Lock()
	for _, id := range s.order {
		sc := s.scans[id]
		done := ""
		if !sc.Finished.IsZero() {
			done = sc.Finished.Format(time.RFC3339)
		}
		result := sc.Headline
		if sc.State == "failed" {
			result = sc.Error
		}
		n := func(k string) string {
			if sc.State != "done" {
				return ""
			}
			return strconv.Itoa(sc.Counts[k])
		}
		gaps := ""
		if sc.State == "done" {
			gaps = strconv.Itoa(sc.Gaps)
		}
		_ = c.Write(cells(sc.Target, sc.Kind, sc.State, sc.By, sc.Queued.Format(time.RFC3339), done, result, n("fix_now"), n("fix_soon"), n("routine"), n("watch"), n("no_action"), gaps))
	}
	s.mu.Unlock()
	c.Flush()
	s.note(r, "downloaded the list of scans", "", "ok", "")
	sendFile(w, "krino-scans.csv", "text/csv; charset=utf-8", b.Bytes())
}

// download hands over one scan's report as a file. The findings come from
// what the scan recorded, through the same code as krino report.
func (s *uiServer) download(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		http.NotFound(w, r)
		return
	}
	dir, name := filepath.Join(s.opt.dir, sc.ID), "krino-"+sc.ID
	gone := func() {
		http.Error(w, "That file was not kept with this scan. Scan again to get it.", http.StatusNotFound)
	}
	file := r.PathValue("file")
	var data []byte
	var kind string
	var err error
	switch file {
	case "report.html":
		kind, name = "text/html; charset=utf-8", name+"-report.html"
		data, err = fileguard.Read(filepath.Join(dir, uiPages[2]), uiFileMax, true)
	case "scan.json":
		kind, name = "application/json", name+"-scan.json"
		data, err = fileguard.Read(filepath.Join(dir, "bundle.json"), uiFileMax, true)
	case "findings.csv", "findings.xlsx", "findings.sarif":
		format := strings.TrimPrefix(file, "findings.")
		kind = map[string]string{"csv": "text/csv; charset=utf-8", "sarif": "application/sarif+json",
			"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}[format]
		name += "-findings." + format
		bundle := filepath.Join(dir, "bundle.json")
		if _, statErr := os.Stat(bundle); statErr != nil {
			gone()
			return
		}
		var b bytes.Buffer
		err = reportCmd(&b, []string{"--bundle", bundle, "--format", format})
		data = b.Bytes()
	default:
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		gone()
		return
	}
	if err != nil {
		fmt.Fprintf(s.log, "download of %s: %v\n", file, err)
		http.Error(w, "That file could not be made.", http.StatusInternalServerError)
		return
	}
	s.note(r, "downloaded a report", sc.Kind+" "+sc.Target, "ok", file)
	sendFile(w, name, kind, data)
}
