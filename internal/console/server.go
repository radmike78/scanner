package console

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

type member struct {
	Delegation *exceptionMandate `json:"exception_delegation,omitempty"`
	Policy     string            `json:"certificate_policy_oid,omitempty"`
	Subject    string            `json:"federated_subject,omitempty"`
	URI        string            `json:"uri,omitempty"`
	Next       string            `json:"next_spki_sha256,omitempty"`
	Retire     string            `json:"retire_at,omitempty"`
	ID         string            `json:"id"`
	Role       string            `json:"role"`
	Key        string            `json:"spki_sha256"`
}

type tenant struct {
	Access            *accessPolicy          `json:"access_review,omitempty"`
	Exceptions        report.ExceptionPolicy `json:"exception_policy,omitzero"`
	current           CurrentSource
	backend           ReviewBackend
	RequireFederation bool        `json:"require_federation,omitempty"`
	Checkpoint        *Checkpoint `json:"checkpoint,omitempty"`
	RequireURI        bool        `json:"require_uri,omitempty"`
	ID                string      `json:"id"`
	Results           string      `json:"results,omitempty"`
	Snapshot          string      `json:"snapshot,omitempty"`
	Members           []member    `json:"members"`
}

type config struct {
	RequireFloor  bool           `json:"require_directory_floor,omitempty"`
	DirectoryPoll jsontext.Value `json:"directory_poll,omitempty"`
	Browser       *browserConfig `json:"browser_login,omitempty"`
	ClientCRL     *crlFile       `json:"client_crl,omitempty"`
	Federation    *federation    `json:"federation,omitempty"`
	LogEvents     bool           `json:"log_events,omitempty"`
	Revoked       []string       `json:"revoked_cert_sha256,omitempty"`
	Schema        string         `json:"schema"`
	Port          int            `json:"port"`
	Certificate   string         `json:"certificate"`
	Key           string         `json:"key"`
	CA            string         `json:"client_ca"`
	State         string         `json:"state"`
	Tenants       []tenant       `json:"tenants"`
}
type principal struct {
	member
	ws    *workspace
	limit *allowance
}
type service struct {
	browser     *browserLogin
	revocations *revocations
	verifier    *verifier
	logger      *slog.Logger
	revoked     map[string]bool
	identities  map[string]bool
	host        string
	users       map[string]principal
	slots       chan struct{}
}

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$`)
var keyPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var errConfig = errors.New("invalid private console configuration, evidence or state")

// Administrator-owned absolute paths only. Never derive input paths from HTTP.
func privateFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errConfig
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > limit {
		return nil, errConfig
	}
	f, err := fileguard.Open(path, limit, true)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil || !os.SameFile(info, got) || got.Mode().Perm()&0077 != 0 {
		return nil, errConfig
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errConfig
	}
	return data, nil
}

func hashHex(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func loadWorkspace(t tenant, state string) (*workspace, error) {
	return loadWorkspaceContext(context.Background(), t, state)
}

func loadWorkspaceContext(ctx context.Context, t tenant, state string) (*workspace, error) {
	if !t.Exceptions.Valid() || !idPattern.MatchString(t.ID) || t.current == nil && t.backend == nil && (t.Results == "") == (t.Snapshot == "") || len(t.Members) == 0 {
		return nil, errConfig
	}
	ws := &workspace{exceptions: t.Exceptions, id: t.ID, sources: make(map[string][]byte)}
	if t.current != nil {
		ws.current = t.current
		return ws, nil
	}
	for _, m := range t.Members {
		if m.Role == "analyst" {
			ws.analysts = append(ws.analysts, m.ID)
		}
	}
	var raw []byte
	var err error
	results := t.Results != ""
	var expected string
	if t.backend != nil {
		ws.backend = t.backend
		var name, format string
		name, format, raw, expected = t.backend.Source()
		if name != t.ID || !keyPattern.MatchString(expected) || (format != "results" && format != "snapshot") {
			return nil, errConfig
		}
		results = format == "results"
	} else {
		path := t.Results
		if path == "" {
			path = t.Snapshot
		}
		raw, err = privateFile(path, 4<<20)
		if err != nil {
			return nil, errConfig
		}
	}
	if results {
		var b bytes.Buffer
		var scope report.ResultScope
		if src, ok := t.backend.(interface{ Scanners() []string }); ok && len(src.Scanners()) > 0 {
			scope, err = report.SelectScanners(src.Scanners())
			if err != nil {
				return nil, errConfig
			}
		}
		if _, err := scope.ImportResults(bytes.NewReader(raw), &b); err != nil {
			return nil, errConfig
		}
		// Only validated, embedded report objects can be downloaded. Ignore
		// filenames, URLs, selectors and credentials in source metadata.
		var doc struct {
			Assets []struct {
				Runs []struct {
					Report jsontext.Value `json:"report"`
				} `json:"runs"`
			} `json:"assets"`
		}
		if json.Unmarshal(raw, &doc) != nil {
			return nil, errConfig
		}
		for _, a := range doc.Assets {
			for _, r := range a.Runs {
				if r.Report != nil {
					ws.sources[hashHex(r.Report)] = r.Report
				}
			}
		}
		raw = b.Bytes()
	}
	ws.portfolio, err = report.ReadPortfolio(bytes.NewReader(raw), false, "")
	if err != nil {
		return nil, errConfig
	}
	if ws.backend != nil {
		if expected != ws.portfolio.Digest {
			return nil, errConfig
		}
		ws.initProjection()
		if err := ws.sync(ctx); err != nil {
			return nil, err
		}
		return ws, nil
	}
	ws.path = filepath.Join(state, t.ID+"."+ws.portfolio.Digest+".json")
	if err := ws.restore(); err != nil {
		return nil, err
	}
	return ws, nil
}

func configure(c config) (*http.Server, error) {
	return configureState(c, "")
}

// For an offline archive operation, the target may be an empty recovery
// directory. In that case the archive itself must satisfy the checkpoint
// before publishing. Serving and preflight never permit missing state.
func configureState(c config, recoveryTarget string) (*http.Server, error) {
	if c.Schema != "krino.console/v1" || len(c.Tenants) < 1 || len(c.Tenants) > 8 || c.Port < 1024 || c.Port > 65535 {
		return nil, errConfig
	}
	cert, err := privateFile(c.Certificate, 65536)
	if err != nil {
		return nil, errConfig
	}
	key, err := privateFile(c.Key, 65536)
	if err != nil {
		return nil, errConfig
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errConfig
	}
	if pair.Leaf == nil || pair.Leaf.VerifyHostname("127.0.0.1") != nil || time.Now().Before(pair.Leaf.NotBefore) || time.Now().After(pair.Leaf.NotAfter) {
		return nil, errConfig
	}
	ca, err := privateFile(c.CA, 65536)
	if err != nil {
		return nil, errConfig
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errConfig
	}
	srv := &service{host: net.JoinHostPort("127.0.0.1", strconv.Itoa(c.Port)), users: make(map[string]principal), slots: make(chan struct{}, 4)}
	if c.LogEvents {
		srv.logger = eventLog(os.Stderr)
	}
	if c.ClientCRL != nil {
		srv.revocations, err = loadRevocations(*c.ClientCRL, ca, time.Now())
		if err != nil {
			return nil, errConfig
		}
	}
	if c.Federation != nil {
		srv.verifier, err = newVerifier(*c.Federation)
		if err != nil {
			return nil, errConfig
		}
	}
	if c.Browser != nil {
		srv.browser, err = openBrowserLogin(*c.Browser, srv.verifier, srv.host)
		if err != nil {
			return nil, errConfig
		}
	}
	subjects := map[string]bool{}
	srv.revoked = map[string]bool{}
	srv.identities = map[string]bool{}
	for _, digest := range c.Revoked {
		if !keyPattern.MatchString(digest) || srv.revoked[digest] {
			return nil, errConfig
		}
		srv.revoked[digest] = true
	}
	ids := map[string]bool{}
	for _, tenant := range c.Tenants {
		if ids[tenant.ID] || len(tenant.Members) > 128 {
			return nil, errConfig
		}
		ids[tenant.ID] = true
		access, err := srv.openAccess(&tenant, c.State)
		if err != nil {
			return nil, err
		}
		ws, err := loadWorkspace(tenant, c.State)
		if err != nil {
			return nil, err
		}
		if (tenant.ID != recoveryTarget || len(ws.events) > 0) && !ws.matches(tenant.Checkpoint) {
			return nil, errStore
		}
		ws.access = access
		actors := map[string]bool{}
		for _, m := range tenant.Members {
			if !m.validMandate(tenant, ws) {
				return nil, errConfig
			}
			switch m.Role {
			case "inactive":
				if access == nil || access.roles[m.ID] != "inactive" {
					return nil, errConfig
				}
			case "analyst", "approver", "viewer", "custodian", "monitor", "delegate":
			default:
				return nil, errConfig
			}
			if !idPattern.MatchString(m.ID) || actors[m.ID] || !keyPattern.MatchString(m.Key) || srv.users[m.Key].ws != nil {
				return nil, errConfig
			}
			if tenant.RequireFederation && m.Subject == "" {
				return nil, errConfig
			}
			if m.Subject != "" {
				if srv.verifier == nil || !identifier(m.Subject) || subjects[m.Subject] {
					return nil, errConfig
				}
				subjects[m.Subject] = true
			}
			actors[m.ID] = true
			if err := srv.enroll(ws, m, tenant.RequireURI); err != nil {
				return nil, err
			}
		}
	}
	if c.DirectoryPoll != nil && srv.configurePoll(c.DirectoryPoll, pair.Leaf) != nil {
		return nil, errConfig
	}
	if !srv.verifier.coversSubjects(subjects) {
		return nil, errConfig
	}
	if err := srv.loadDirectoryFloor(c); err != nil {
		return nil, err
	}
	return &http.Server{Addr: srv.host, Handler: srv, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true},
		ErrorLog:  log.New(io.Discard, "", 0)}, nil
}

func readConfig(path string) (config, error) {
	raw, err := privateFile(path, 128<<10)
	var c config
	if err != nil || json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil {
		return config{}, errConfig
	}
	return c, nil
}

// Serve exposes no unauthenticated route, including health and readiness.
func Serve(ctx context.Context, path string) error {
	c, err := readConfig(path)
	if err != nil {
		return err
	}
	lock, err := lockState(c.State)
	if err != nil {
		return err
	}
	defer lock.Close()
	server, err := configure(c)
	if err != nil {
		return err
	}
	srv := server.Handler.(*service)
	if srv.verifier != nil && srv.verifier.directory != nil {
		if r := srv.verifier.directory.restrictions; r != nil && !r.persist() {
			return errStore
		}
	}
	return listen(ctx, server)
}

func listen(ctx context.Context, server *http.Server) error {
	ln, err := net.Listen("tcp4", server.Addr)
	if err != nil {
		return errors.New("cannot bind private console")
	}
	if srv, ok := server.Handler.(*service); ok {
		stopPoll := srv.startPoll(ctx)
		defer stopPoll()
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		select {
		case <-stop:
			done <- nil
			return
		case <-ctx.Done():
		}
		deadline, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
		defer cancel()
		if server.Shutdown(deadline) != nil {
			done <- server.Close()
			return
		}
		done <- nil
	}()
	err = server.ServeTLS(ln, "", "")
	close(stop)
	shutdownErr := <-done
	if errors.Is(err, http.ErrServerClosed) {
		return shutdownErr
	}
	return errors.New("console stopped unexpectedly")
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", policy(true)+"; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	// Never attribute failed authentication to a claimed tenant. After
	// successful authentication count denials only in the bound workspace.
	var authenticated *workspace
	deny := func(code int) {
		switch {
		case authenticated == nil:
			s.event("client_rejected")
		case code == 403 || code == 404 || code == 405:
			authenticated.counts.denied.Add(1)
			s.event("access_denied")
		case code == 400 || code == 413:
			s.event("input_rejected")
		case code == 429:
			authenticated.counts.limited.Add(1)
			h.Set("Retry-After", "1")
			s.event("rate_limited")
		case code == 503:
			s.event("service_unavailable")
		}
		http.Error(w, http.StatusText(code), code)
	}
	if r.Host != s.host || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.IsAbs() || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		deny(403)
		return
	}
	now := time.Now()
	if s.browser != nil && (r.URL.Path == "/sign-in" || r.URL.Path == "/sign-out" || r.URL.Path == "/oidc/return" || r.URL.Path == "/oidc/confirm") {
		if status := s.handleLogin(w, r, now); status != 0 {
			deny(status)
		}
		return
	}
	user, ok := s.authorize(r, now)
	if !ok {
		deny(403)
		return
	}
	stillAuthorized := func() bool {
		current, ok := s.authorize(r, time.Now())
		return ok && current == user
	}
	authenticated = user.ws
	if !user.limit.acquire(now, r.Method != "GET") {
		deny(429)
		return
	}
	defer user.limit.release()
	s.event("client_authenticated")
	sites, origins := r.Header.Values("Sec-Fetch-Site"), r.Header.Values("Origin")
	if len(sites) > 1 || len(sites) == 1 && sites[0] != "none" && sites[0] != "same-origin" ||
		len(origins) > 1 || len(origins) == 1 && origins[0] != "https://"+s.host ||
		(r.Method == "GET" && (r.ContentLength != 0 || len(r.TransferEncoding) > 0)) {
		deny(403)
		return
	}
	ws := user.ws
	probe := r.URL.Path == "/health" || r.URL.Path == "/ready"
	metrics := r.URL.Path == "/metrics"
	if user.Role == "monitor" && (!probe && !metrics || r.Method != "GET") || metrics && user.Role != "monitor" {
		deny(403)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		ws.counts.busy.Add(1)
		deny(503)
		return
	}
	// Keep the verified portfolio request-local. A concurrent renewal cannot
	// change a response in progress or cause an export of a different digest.
	view := ws.portfolio
	path := r.URL.Path
	if ws.current != nil {
		if r.Method != "GET" {
			deny(405)
			return
		}
		if !probe && !metrics && path != "/" && !strings.HasPrefix(path, "/current/") {
			deny(404)
			return
		}
		var err error
		view, err = ws.readCurrent(r.Context())
		if err != nil {
			ws.counts.storageFailures.Add(1)
			deny(503)
			return
		}
		if strings.HasPrefix(path, "/current/") {
			pin, rest, ok := strings.Cut(strings.TrimPrefix(path, "/current/"), "/")
			if !ok || (rest != "assessment.json" && rest != "assessment.xlsx" && rest != "assessment.csv" && rest != "assessment.sarif") {
				deny(404)
				return
			}
			if pin != view.Digest {
				deny(409)
				return
			}
			path = "/" + rest
		}
	}
	if ws.sync(r.Context()) != nil {
		ws.counts.storageFailures.Add(1)
		deny(503)
		return
	}
	if r.Method == "GET" && (probe || metrics) {
		n, ready := ws.probe()
		if !stillAuthorized() {
			deny(403)
			return
		}
		if !ready || view.Authentication != nil && !time.Now().Before(view.Authentication.ValidUntil) {
			deny(503)
			return
		}
		if probe {
			w.WriteHeader(204)
			return
		}
		h.Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if ws.metrics(w, view, n, r.TLS.VerifiedChains[0][0].NotAfter) != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	if r.URL.Path == "/access" {
		if !ws.access.administrator(user.ID) || !stillAuthorized() {
			deny(403)
			return
		}
		if status := ws.access.handle(w, r, user, stillAuthorized); status != 0 {
			deny(status)
		}
		return
	}
	if r.URL.Path == "/decision" {
		if r.Method != "POST" || user.Role != "analyst" && user.Role != "approver" && user.Role != "delegate" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "https://"+s.host || len(r.Header.Values("X-Krino-Intent")) != 1 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("X-Krino-Intent") != "review" || r.Header.Get("Content-Type") != "application/json" {
			deny(403)
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if err != nil {
			deny(413)
			return
		}
		if len(r.Trailer) != 0 || !stillAuthorized() {
			deny(403)
			return
		}
		var d decision
		if json.Unmarshal(b, &d, json.RejectUnknownMembers(true)) != nil {
			deny(400)
			return
		}
		event, err := ws.commit(r.Context(), user.member, d, stillAuthorized)
		if err == errAuthorization {
			deny(403)
			return
		}
		if err == errStore {
			ws.counts.storageFailures.Add(1)
			s.event("review_store_failure")
			deny(503)
			return
		}
		if err != nil {
			ws.counts.conflicts.Add(1)
			deny(409)
			return
		}
		ws.counts.committed.Add(1)
		s.event("review_committed")
		h.Set("Content-Type", "application/json")
		if json.MarshalWrite(w, event) != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	if r.Method != "GET" {
		deny(405)
		return
	}
	var events []Event
	if path == "/" || path == "/history.json" {
		var ready bool
		events, ready = ws.history()
		if !ready {
			deny(503)
			return
		}
	} else if _, ready := ws.probe(); !ready {
		deny(503)
		return
	}
	if !stillAuthorized() {
		deny(403)
		return
	}
	if view.Authentication != nil && !time.Now().Before(view.Authentication.ValidUntil) {
		deny(503)
		return
	}
	switch path {
	case "/":
		h.Set("Content-Type", "text/html; charset=utf-8")
		if err := Render(w, view, Session{DirectoryUntil: s.directoryUntil(user), BrowserUntil: s.browser.expires(r, now), ExceptionDays: ws.exceptionLimits(), Delegation: user.Delegation, Credential: user.credentialSummary(), Current: ws.current != nil, Originals: len(ws.sources) > 0, Tenant: ws.id, Role: user.Role, Actor: user.ID, History: events, Analysts: ws.analysts, Expires: r.TLS.VerifiedChains[0][0].NotAfter.UTC().Format(time.RFC3339)}); err != nil {
			panic(http.ErrAbortHandler)
		}
	case "/history.json":
		h.Set("Content-Type", "application/json")
		h.Set("Content-Disposition", "attachment; filename=history.json")
		if err := json.MarshalWrite(w, ledger{"krino.history/v1", ws.id, view.Digest, events}); err != nil {
			panic(http.ErrAbortHandler)
		}
	case "/assessment.xlsx", "/assessment.csv", "/assessment.json", "/assessment.sarif":
		format := strings.TrimPrefix(path, "/assessment.")
		h.Set("Content-Type", map[string]string{"sarif": "application/sarif+json", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "json": "application/json", "csv": "text/csv; charset=utf-8"}[format])
		h.Set("Content-Disposition", "attachment; filename=assessment."+format)
		if view.Write(w, format) != nil {
			panic(http.ErrAbortHandler)
		}
	default:
		key, ok := strings.CutPrefix(r.URL.Path, "/source/")
		if !ok || user.Role != "custodian" || !keyPattern.MatchString(key) || ws.sources[key] == nil {
			deny(404)
			return
		}
		h.Set("Content-Disposition", "attachment; filename=source-"+key+".json")
		h.Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(ws.sources[key]); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}
