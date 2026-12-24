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
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/access"
	"github.com/radmike78/scanner/pkg/bundle"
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
	// needs is the permission a signed-in person must hold, and either
	// lists permissions any one of which will do. Both empty, on a route
	// that is not open, means anyone signed in.
	needs  access.Permission
	either []access.Permission
	// early routes are answered for someone who still has to replace a
	// password somebody else chose.
	early bool
	h     http.HandlerFunc
}

func (s *uiServer) routes() []uiRoute {
	scans := []access.Permission{access.Scan, access.ScanConnected}
	return []uiRoute{
		{pattern: "GET /sign-in", open: true, h: s.signInPage},
		{pattern: "GET /auth/options", open: true, h: s.signInOptions},
		{pattern: "POST /auth/sign-in", open: true, h: s.signInPassword},
		{pattern: "GET /auth/provider/{name}", open: true, h: s.providerBegin},
		{pattern: "GET /auth/provider/{name}/return", open: true, h: s.providerReturn},
		{pattern: "GET /auth/saml/{name}/metadata", open: true, h: s.samlMetadata},
		{pattern: "POST /auth/saml/{name}/acs", open: true, h: s.samlReceive},
		{pattern: "GET /auth/saml/{name}/finish", open: true, h: s.samlFinish},
		{pattern: "POST /auth/sign-out", early: true, h: s.signOut},
		{pattern: "POST /auth/password", early: true, h: s.changePassword},

		{pattern: "GET /{$}", h: s.home},
		{pattern: "GET /api/state", h: s.state},
		{pattern: "GET /api/scans.csv", needs: access.DownloadReports, h: s.scansCSV},
		{pattern: "POST /api/scans", either: scans, h: s.start},
		{pattern: "GET /api/repeats", either: scans, h: s.listRepeats},
		{pattern: "POST /api/repeats", either: scans, h: s.addRepeat},
		{pattern: "POST /api/repeats/{id}/remove", either: append(scans, access.CancelScans), h: s.removeRepeat},
		{pattern: "GET /api/accepted", needs: access.ReadReports, h: s.listAccepted},
		{pattern: "POST /api/accepted", needs: access.AcceptRisks, h: s.addAccepted},
		{pattern: "POST /api/accepted/{id}/remove", needs: access.AcceptRisks, h: s.removeAccepted},
		{pattern: "GET /api/alerts", needs: access.Connect, h: s.listAlerts},
		{pattern: "POST /api/alerts", needs: access.Connect, h: s.addAlert},
		{pattern: "POST /api/alerts/{name}/test", needs: access.Connect, h: s.testAlert},
		{pattern: "POST /api/alerts/{name}/remove", needs: access.Connect, h: s.removeAlert},
		{pattern: "POST /api/scans/{id}/cancel", either: append(scans, access.CancelScans), h: s.cancel},
		{pattern: "GET /scan/{id}/{$}", needs: access.ReadReports, h: s.report},
		{pattern: "GET /scan/{id}/download/{file}", needs: access.DownloadReports, h: s.download},
		{pattern: "POST /scan/{id}/ask", needs: access.AskModel, h: s.ask},
		{pattern: "POST /scan/{id}/fix", needs: access.Fix, h: s.fix},
		{pattern: "POST /api/scans/{id}/libraries", needs: access.Fix, h: s.libraries},
		{pattern: "GET /scan/{id}/fix/{rank}", needs: access.ReadReports, h: s.fixStatus},
		{pattern: "GET /scan/{id}/fixes", needs: access.ReadReports, h: s.fixStatus},

		{pattern: "GET /api/connections", needs: access.Connect, h: s.connections},
		{pattern: "POST /api/connections", needs: access.Connect, h: s.connect},
		{pattern: "POST /api/connections/{name}/check", needs: access.Connect, h: s.checkConnection},
		{pattern: "POST /api/connections/{name}/remove", needs: access.Connect, h: s.disconnect},

		{pattern: "GET /api/people", either: []access.Permission{access.ManagePeople, access.ManageRoles}, h: s.people},
		{pattern: "POST /api/people", needs: access.ManagePeople, h: s.addPerson},
		{pattern: "POST /api/people/{name}", needs: access.ManagePeople, h: s.changePerson},
		{pattern: "POST /api/people/{name}/remove", needs: access.ManagePeople, h: s.removePerson},
		{pattern: "POST /api/roles", needs: access.ManageRoles, h: s.putRole},
		{pattern: "POST /api/roles/{name}", needs: access.ManageRoles, h: s.putRole},
		{pattern: "POST /api/roles/{name}/remove", needs: access.ManageRoles, h: s.removeRole},

		{pattern: "GET /api/groups", needs: access.ManagePeople, h: s.groups},
		{pattern: "POST /api/groups", needs: access.ManagePeople, h: s.putGroup},
		{pattern: "POST /api/groups/sync", needs: access.ManagePeople, h: s.syncNow},
		{pattern: "POST /api/groups/{name}", needs: access.ManagePeople, h: s.putGroup},
		{pattern: "POST /api/groups/{name}/remove", needs: access.ManagePeople, h: s.removeGroup},

		{pattern: "GET /api/providers", needs: access.ManageSettings, h: s.providerList},
		{pattern: "POST /api/providers", needs: access.ManageSettings, h: s.putProvider},
		{pattern: "POST /api/providers/{name}/check", needs: access.ManageSettings, h: s.checkProviderNow},
		{pattern: "POST /api/providers/{name}/remove", needs: access.ManageSettings, h: s.removeProvider},
		{pattern: "GET /api/settings", needs: access.ManageSettings, h: s.settings},
		{pattern: "POST /api/settings", needs: access.ManageSettings, h: s.putSettings},
		{pattern: "GET /api/papers", needs: access.ManageSettings, h: s.papersSettings},
		{pattern: "POST /api/papers", needs: access.ManageSettings, h: s.putPapersSettings},
		{pattern: "POST /api/papers/evaluations", needs: access.ManageSettings, h: s.putEvaluations},
		{pattern: "POST /api/papers/aware", needs: access.ManageSettings, h: s.putAware},

		{pattern: "GET /api/activity", needs: access.ReadActivity, h: s.recent},
		{pattern: "GET /api/activity.csv", needs: access.ReadActivity, h: s.recent},
	}
}

// openAccess reads who may sign in, and prepares sign-in through each
// identity provider that is set.
func (s *uiServer) openAccess(scheme, host, port string) error {
	s.acc = &access.Store{Path: filepath.Join(s.opt.dir, uiAccessFile)}
	s.sessions, s.limiter = access.NewSessions(), access.NewLimiter()
	s.activity = &access.Activity{Path: filepath.Join(s.opt.dir, uiActivityFile)}
	s.prov.Store(&uiProviders{oidc: map[string]*access.OIDC{}, saml: map[string]uiSAML{}, broken: map[string]string{}})
	s.base = scheme + "://" + net.JoinHostPort(host, port)
	if s.opt.public != nil {
		s.base = scheme + "://" + s.opt.public.Host
	}
	var err error
	if s.shared, err = s.acc.InUse(); err != nil || !s.shared {
		return err
	}
	s.applySettings()
	return s.loadProviders()
}

// loadProviders makes the identity providers that are set up ready to sign
// people in, replacing whatever set was in use. One that cannot be made
// ready is left out and its reason kept, so that a mistake in one does not
// stop people signing in through the others.
func (s *uiServer) loadProviders() error {
	list, err := s.acc.Providers()
	if err != nil {
		return err
	}
	next := &uiProviders{list: list, oidc: map[string]*access.OIDC{}, saml: map[string]uiSAML{}, broken: map[string]string{}}
	for _, p := range list {
		var err error
		switch p.Kind {
		case access.KindOIDC:
			var c *access.OIDC
			if c, err = access.NewOIDC(p, s.base+"/auth/provider/"+p.Name+"/return"); err == nil {
				next.oidc[p.Name] = c
			}
		case access.KindSAML:
			var c *access.SAML
			if c, err = access.NewSAML(p, s.base); err == nil {
				next.saml[p.Name] = c
			}
		case access.KindLDAP:
			var l *access.LDAP
			if l, err = access.NewLDAP(p); err == nil {
				next.ldap = append(next.ldap, l)
			}
		}
		if err != nil {
			next.broken[p.Name] = upperInitial(err.Error())
			fmt.Fprintf(s.log, "sign-in through %q is not set up correctly: %v\n", p.Name, err)
		}
	}
	s.prov.Store(next)
	return nil
}

// applySettings puts the sign-in settings an administrator chose into use.
func (s *uiServer) applySettings() {
	set := s.acc.Settings()
	s.sessions.SetLimits(time.Duration(set.IdleMinutes)*time.Minute, time.Duration(set.SessionHours)*time.Hour)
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

// everything is what the person a console was started for may do.
func everything() access.Allowed {
	all := access.Allowed{}
	for _, p := range access.Permissions {
		all[p] = true
	}
	return all
}

// session works out who a request is from, and what they may do now.
// Started for one person, that is whoever holds the key Krino printed, and
// they may do everything: they are the person the console runs as. Shared,
// it is whoever signed in, and what they may do is worked out afresh each
// time, so that removing someone, or changing them or a role they hold,
// applies at once.
func (s *uiServer) session(r *http.Request) (uiSession, bool) {
	if !s.shared {
		c, err := r.Cookie(uiCookie)
		if err != nil || !s.allowed(c.Value) {
			return uiSession{}, false
		}
		return uiSession{Session: access.Session{Name: s.user, Roles: []access.Role{access.Admin}, Label: "Administrator", Allowed: everything(), Source: "local"}}, true
	}
	c, err := r.Cookie(s.sessionCookie())
	if err != nil {
		return uiSession{}, false
	}
	sess, ok := s.sessions.Get(c.Value)
	if !ok {
		return uiSession{}, false
	}
	who := access.Who{Provider: sess.Provider, Groups: sess.Groups, Email: sess.Email}
	if sess.Source == "account" {
		if _, still := s.acc.Still(sess.Name); !still {
			s.sessions.End(c.Value)
			return uiSession{}, false
		}
		who = access.Who{Account: sess.Name}
	}
	g, roles, ok := s.acc.GrantFor(who)
	if !ok {
		// Nothing gives them a role any more: their own was removed, they
		// were taken out of every group, or their provider is gone.
		s.sessions.End(c.Value)
		return uiSession{}, false
	}
	sess.Roles = roles
	sess.Allowed, sess.Label = g.Allowed, g.Label
	return uiSession{Session: sess, id: c.Value}, true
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
		// A SAML provider has the browser post its answer here from the
		// provider's own site, as a form. That one address takes it; what
		// arrives is believed only if signed, and only finishes a sign-in
		// this console began.
		foreign := r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/auth/saml/") && strings.HasSuffix(r.URL.Path, "/acs")
		if r.Method != http.MethodGet && !foreign {
			// Anything else that changes something must come from the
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
		case !rt.allows(sess.Session):
			need := rt.needs
			if need == "" {
				need = rt.either[0]
			}
			s.deny(w, r, need)
		default:
			rt.h(w, r)
		}
	})
}

// allows reports whether someone may use this route at all.
func (rt uiRoute) allows(sess access.Session) bool {
	if rt.needs != "" {
		return sess.Can(rt.needs)
	}
	for _, p := range rt.either {
		if sess.Can(p) {
			return true
		}
	}
	return len(rt.either) == 0
}

// deny refuses something the person may not do, and records that they tried.
func (s *uiServer) deny(w http.ResponseWriter, r *http.Request, need access.Permission) {
	sess := who(r)
	s.note(r, "tried to "+need.Doing(), "", "refused", "not allowed for "+sess.Label)
	s.refuse(w, http.StatusForbidden, "You are not allowed to "+need.Doing()+". Your role is "+sess.Label+".")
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
	return s.noteAs(r, sess.Name, sess.Label, action, target, outcome, detail)
}

func (s *uiServer) noteAs(r *http.Request, name, role, action, target, outcome, detail string) bool {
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
	Label   string          `json:"role_label"`
	Source  string          `json:"source"`
	Can     map[string]bool `json:"can"`
}

func (s *uiServer) me(sess access.Session) uiMe {
	m := uiMe{Name: sess.Name, Display: sess.Display, Label: sess.Label, Source: sess.Source, Can: map[string]bool{}}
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
	type button struct {
		Name  string `json:"name"`
		Label string `json:"label"`
	}
	out := map[string]any{"shared": s.shared}
	buttons := []button{}
	for _, p := range s.provs().list {
		if p.Kind == access.KindLDAP {
			out["directory"] = p.Title()
		} else {
			buttons = append(buttons, button{p.Name, p.Title()})
		}
	}
	out["providers"] = buttons
	all, err := s.acc.Accounts()
	out["password"] = err == nil && len(all) > 0 || len(s.provs().ldap) > 0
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

// signInPassword signs someone in with a name and password: a Krino
// account when there is one of that name, and otherwise the directory.
func (s *uiServer) signInPassword(w http.ResponseWriter, r *http.Request) {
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
	wrong := func() {
		tries := s.acc.Settings().WrongTries
		s.limiter.Fail("name:"+name, tries)
		s.limiter.Fail("from:"+from, 6*tries)
		s.noteAs(r, name, "", "tried to sign in", "", "refused", "wrong name or password")
		s.refuse(w, http.StatusUnauthorized, "That name and password do not match an account.")
	}
	// A name Krino has an account for is only ever checked against that
	// account. Its password is never offered to a directory, and nobody
	// in a directory can pass as it.
	_, local, err := s.acc.Find(name)
	if err != nil {
		fmt.Fprintf(s.log, "sign-in could not be checked: %v\n", err)
		s.refuse(w, http.StatusInternalServerError, "Krino could not check that. Whoever runs it should look at its output.")
		return
	}
	if local || len(s.provs().ldap) == 0 {
		a, err := s.acc.Verify(name, in.Password)
		if err != nil {
			wrong()
			return
		}
		s.limiter.Clear("name:" + name)
		s.begin(w, r, access.Session{Name: a.Name, Source: "account", MustChange: a.MustChange}, false)
		return
	}
	down := false
	for _, dir := range s.provs().ldap {
		id, err := dir.SignIn(r.Context(), name, in.Password)
		switch {
		case err == nil:
			s.limiter.Clear("name:" + name)
			s.begin(w, r, access.Session{Name: id.Name, Display: id.Display, Groups: id.Groups, Email: id.Email, Source: "provider", Provider: dir.Name()}, false)
			return
		case errors.Is(err, access.ErrSignIn):
		default:
			down = true
			fmt.Fprintf(s.log, "sign-in through the directory %q: %v\n", dir.Name(), err)
		}
	}
	if down {
		s.noteAs(r, name, "", "tried to sign in", "", "failed", "the directory could not be asked")
		s.refuse(w, http.StatusBadGateway, "Your directory could not be reached to check that. Try again in a moment.")
		return
	}
	wrong()
}

// begin signs someone in. Signing in again gives a fresh session: whatever
// value the browser held before is not kept.
func (s *uiServer) begin(w http.ResponseWriter, r *http.Request, sess access.Session, redirect bool) {
	if c, err := r.Cookie(s.sessionCookie()); err == nil {
		s.sessions.End(c.Value)
	}
	source := "with a Krino account"
	if sess.Provider != "" {
		source = "through " + sess.Provider
	}
	// Whoever signs in holds at least one role, of their own or through
	// a group. Someone a provider vouches for who has been given nothing
	// here is not let in.
	who := access.Who{Provider: sess.Provider, Groups: sess.Groups, Email: sess.Email}
	if sess.Source == "account" {
		who = access.Who{Account: sess.Name}
	}
	g, _, known := s.acc.GrantFor(who)
	if sess.Provider != "" {
		s.sync.saw(sess.Provider, sess.Groups)
	}
	if !known {
		s.noteAs(r, sess.Name, "", "tried to sign in", "", "refused", "accepted "+source+", with no role in Krino")
		if redirect {
			http.Redirect(w, r, "/sign-in?why=norole", http.StatusSeeOther)
			return
		}
		s.refuse(w, http.StatusForbidden, "Your name and password are right, but you have not been given a role in Krino. Ask a Krino administrator to give you one.")
		return
	}
	id, err := s.sessions.Start(sess)
	if err != nil || !s.noteAs(r, sess.Name, g.Label, "signed in", "", "ok", source) {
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
		s.limiter.Fail("name:"+sess.Name, s.acc.Settings().WrongTries)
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

// providerBegin sends the browser to an identity provider to sign in.
func (s *uiServer) providerBegin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var addr, binding string
	var err error
	switch {
	case s.provs().oidc[name] != nil:
		addr, binding, err = s.provs().oidc[name].Begin(r.Context())
	case s.provs().saml[name] != nil:
		addr, binding, err = s.provs().saml[name].Begin()
	default:
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	if err != nil {
		fmt.Fprintf(s.log, "sign-in through %q could not start: %v\n", name, err)
		http.Redirect(w, r, "/sign-in?why=unreachable", http.StatusSeeOther)
		return
	}
	setBinding(w, uiBinding, binding, s.secure)
	http.Redirect(w, r, addr, http.StatusSeeOther)
}

// vouched finishes a sign-in an identity provider has answered.
func (s *uiServer) vouched(w http.ResponseWriter, r *http.Request, provider string, id access.Identity, err error) {
	switch {
	case err != nil:
		fmt.Fprintf(s.log, "sign-in through %q: %v\n", provider, err)
		s.noteAs(r, "", "", "tried to sign in", "", "refused", "the answer from "+provider+" was not accepted")
		http.Redirect(w, r, "/sign-in?why=provider", http.StatusSeeOther)
	default:
		s.begin(w, r, access.Session{Name: id.Name, Display: id.Display, Groups: id.Groups, Email: id.Email, Source: "provider", Provider: provider}, true)
	}
}

func (s *uiServer) binding(w http.ResponseWriter, r *http.Request) string {
	binding := ""
	if c, err := r.Cookie(uiBinding); err == nil {
		binding = c.Value
	}
	clearCookie(w, uiBinding, "/auth/", s.secure)
	return binding
}

// providerReturn is where an OpenID Connect provider sends the browser back.
func (s *uiServer) providerReturn(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p := s.provs().oidc[name]
	if p == nil {
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	binding, q := s.binding(w, r), r.URL.Query()
	if q.Get("error") != "" {
		// The person backed out at the provider, or it refused them.
		s.noteAs(r, "", "", "tried to sign in", "", "refused", name+" did not sign them in")
		http.Redirect(w, r, "/sign-in?why=declined", http.StatusSeeOther)
		return
	}
	id, err := p.Finish(r.Context(), q.Get("state"), q.Get("code"), binding)
	s.vouched(w, r, name, id, err)
}

// samlMetadata describes the console to a SAML provider.
func (s *uiServer) samlMetadata(w http.ResponseWriter, r *http.Request) {
	p := s.provs().saml[r.PathValue("name")]
	if p == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(p.Metadata())
}

// samlReceive takes what a SAML provider had the browser post back. The
// post comes from the provider's site, so the browser sends no cookie with
// it: the statement is checked here, and the browser is sent on, within
// this site, to prove it is the one that began.
func (s *uiServer) samlReceive(w http.ResponseWriter, r *http.Request) {
	// The provider is named from the console's own settings, not from
	// the address that was asked for.
	name, p := s.samlNamed(r.PathValue("name"))
	if p == nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/sign-in?why=provider", http.StatusSeeOther)
		return
	}
	ticket, err := p.Receive(r.PostForm.Get("SAMLResponse"), r.PostForm.Get("RelayState"))
	if err != nil {
		s.vouched(w, r, name, access.Identity{}, err)
		return
	}
	http.Redirect(w, r, "/auth/saml/"+name+"/finish?t="+url.QueryEscape(ticket), http.StatusSeeOther)
}

// samlNamed finds a SAML provider, returning its name as it was set up.
func (s *uiServer) samlNamed(asked string) (string, uiSAML) {
	for _, p := range s.provs().list {
		if p.Kind == access.KindSAML && p.Name == asked {
			return p.Name, s.provs().saml[p.Name]
		}
	}
	// A provider put in place without settings, as tests do.
	for name, p := range s.provs().saml {
		if name == asked {
			return name, p
		}
	}
	return "", nil
}

func (s *uiServer) samlFinish(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p := s.provs().saml[name]
	if p == nil {
		http.Redirect(w, r, "/sign-in", http.StatusSeeOther)
		return
	}
	id, err := p.Claim(r.URL.Query().Get("t"), s.binding(w, r))
	s.vouched(w, r, name, id, err)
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
		_ = c.Write(cells(e.Time.Format(time.RFC3339), e.Who, e.Role, e.Action, e.Target, e.Outcome, e.Detail, e.From))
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
	_ = c.Write([]string{"scanned", "kind", "state", "asked_by", "asked_at", "finished_at", "result", "fix_now", "fix_soon", "routine", "watch", "no_action", "parts_not_read", "credentials", "signs_of_harm"})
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
		gaps, creds, harm := "", "", ""
		if sc.State == "done" {
			gaps, creds, harm = strconv.Itoa(sc.Gaps), strconv.Itoa(sc.Credentials), strconv.Itoa(sc.Harm)
		}
		_ = c.Write(cells(sc.Target, sc.Kind, sc.State, sc.By, sc.Queued.Format(time.RFC3339), done, result, n("fix_now"), n("fix_soon"), n("routine"), n("watch"), n("no_action"), gaps, creds, harm))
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
	case "bill-of-materials.cdx.json", "bill-of-materials.spdx.json":
		// The list of what is installed, made from what the scan recorded.
		format := map[string]string{"bill-of-materials.cdx.json": "cyclonedx", "bill-of-materials.spdx.json": "spdx"}[file]
		kind = map[string]string{"cyclonedx": "application/vnd.cyclonedx+json", "spdx": "application/spdx+json"}[format]
		name += "-" + file
		var b *bundle.Bundle
		if b, err = bundle.Load(filepath.Join(dir, "bundle.json")); err == nil {
			data, err = billOfMaterials(b, format)
		}
	case "auditor-papers.zip":
		kind, name = "application/zip", name+"-auditor-papers.zip"
		data, err = s.papers(sc, dir)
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
