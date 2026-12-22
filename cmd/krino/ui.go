package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/collect"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/model"
	"github.com/radmike78/scanner/pkg/playbook"
	"github.com/radmike78/scanner/pkg/verify"
)

// The console is Krino in a browser: name something to scan, read what was
// found, and carry out a fix. It is the same scan and the same report as
// krino assess, and the same playbooks as --ansible, with a page in front.
//
// It is served to this machine only, to the person who started it, and it
// runs as that person. Nothing in it needs root, and it refuses to start as
// root unless told to. A fix is never run until the reader asks for that fix
// and confirms it, and no fix publishes or deploys anything.

//go:embed ui.html
var uiHome []byte

const (
	uiCookie  = "krino_ui"
	uiBody    = 16 << 10
	uiQueue   = 20  // scans waiting
	uiKept    = 200 // scans listed
	uiLogKeep = 400 // lines of a fix's output kept
	uiScanMax = 2 * time.Hour
	uiFixMax  = 90 * time.Minute
)

var uiID = regexp.MustCompile(`^[a-f0-9]{16}$`)

// uiScan is one thing the console was asked to scan.
type uiScan struct {
	ID       string    `json:"id"`
	Target   string    `json:"target"`
	Kind     string    `json:"kind"` // image, cluster or registry
	State    string    `json:"state"`
	Queued   time.Time `json:"queued"`
	Finished time.Time `json:"finished,omitzero"`
	// Progress is the last thing the scan said it was doing.
	Progress string `json:"progress,omitempty"`
	Error    string `json:"error,omitempty"`
	// What it found, for the list.
	Headline string         `json:"headline,omitempty"`
	Counts   map[string]int `json:"counts,omitempty"`
	FixNow   int            `json:"fix_now"`
	Gaps     int            `json:"gaps"`
	// Playbooks are the fixes the console can carry out, by place in the plan.
	Playbooks map[int]string `json:"playbooks,omitempty"`

	// why is the reason a scan gave for not reading something, kept so a
	// failure can say more than that it failed.
	why string

	rep    *plain.Report
	chat   *chatServer
	cancel context.CancelFunc
	fixes  map[int]*fixRun
}

// fixRun is one run of one fix.
type fixRun struct {
	State    string    `json:"state"` // running, done or failed
	Step     string    `json:"step,omitempty"`
	Summary  []string  `json:"summary,omitempty"`
	Error    string    `json:"error,omitempty"`
	Log      string    `json:"log,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`

	lines []string
}

type uiOptions struct {
	dir, file, db string
	buildOptions  []string
	allowRoot     bool
	policies      bool
	client        model.Client
	sendNames     bool
	// ansible and podman are where the tools are, empty when not installed.
	ansible, podman string
}

type uiServer struct {
	opt     uiOptions
	token   string
	hosts   map[string]bool
	origins map[string]bool
	user    string
	self    string
	log     io.Writer

	mu    sync.Mutex
	scans map[string]*uiScan
	order []string // newest first
	queue chan *uiScan
	// fixing holds the one fix allowed to run at a time: each builds an image.
	fixing chan struct{}
	// run carries out a scan. It is assess, replaced in tests.
	run func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error
}

func uiCmd(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:0", "the address on this machine to serve the console on")
	dir := fs.String("dir", "", "where scans and their fixes are kept (default: ~/.local/state/krino/console)")
	path := fs.String("file", "", "integrations file")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	modelName := fs.String("model", "", "your own AI model connection, to ask about what a report shows (krino integrate add model ...); no model is used unless named")
	policies := fs.Bool("include-network-policies", false, "when scanning a cluster, also read which network policies select each workload; the credential needs permission to list them")
	allowRoot := fs.Bool("allow-root", false, "start even as root, and let fixes run as root; not recommended")
	var build multiFlag
	fs.Var(&build, "build-option", "an extra option for podman build when a fix is run, for unusual networks (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: krino ui [--addr 127.0.0.1:PORT] [--model NAME]")
	}
	if os.Geteuid() == 0 && !*allowRoot {
		return errors.New("the console does not run as root. Start it as your own user; if a fix needs more privileges, an administrator can run its playbook with krino_become")
	}
	for _, o := range build {
		if !strings.HasPrefix(o, "--") || strings.ContainsAny(o, " \t\n") {
			return fmt.Errorf("--build-option %q is not a single podman option such as --network=host", o)
		}
	}
	opt := uiOptions{dir: *dir, file: *path, db: *dbDir, buildOptions: build, allowRoot: *allowRoot, policies: *policies}
	if opt.dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		opt.dir = filepath.Join(home, ".local", "state", "krino", "console")
	}
	if err := os.MkdirAll(opt.dir, 0o700); err != nil {
		return err
	}
	if *modelName != "" {
		c, o, err := modelFor(integrationStore(*path), *modelName)
		if err != nil {
			return err
		}
		opt.client, opt.sendNames = c, o.SendNames
	}
	opt.ansible, _ = exec.LookPath("ansible-playbook")
	opt.podman, _ = exec.LookPath("podman")

	ln, err := chatListen(*addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	s, url, err := newUIServer(opt, ln, os.Stderr)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.work(ctx)

	fmt.Fprintf(os.Stderr, "Krino console, for %s on this machine only:\n\n  %s\n\n", s.user, url)
	fmt.Fprintln(os.Stderr, "Scans and fixes run as you. Nothing is published or deployed. Press Ctrl-C to stop.")
	if opt.ansible == "" || opt.podman == "" {
		fmt.Fprintln(os.Stderr, "Fixes cannot be run from the console until Ansible and Podman are installed; scanning works without them.")
	}
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// lockedWriter lets the scan worker, a running fix and the chat write to one
// log without their lines landing on top of each other.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func newUIServer(opt uiOptions, ln net.Listener, log io.Writer) (*uiServer, string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	s := &uiServer{opt: opt, token: hex.EncodeToString(raw), hosts: map[string]bool{}, origins: map[string]bool{},
		log: &lockedWriter{w: log}, scans: map[string]*uiScan{}, queue: make(chan *uiScan, uiQueue), fixing: make(chan struct{}, 1)}
	s.run = func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error {
		return assess(args, assessRun{ctx: ctx, log: log, done: done})
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return nil, "", err
	}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		s.hosts[h+":"+port] = true
		s.origins["http://"+h+":"+port] = true
	}
	s.user = "you"
	if u, err := user.Current(); err == nil && u.Username != "" {
		s.user = u.Username
	}
	if s.self, err = os.Executable(); err != nil {
		return nil, "", err
	}
	s.load()
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	return s, "http://" + host + ":" + port + "/?t=" + s.token, nil
}

// load brings back the scans of earlier runs. Their reports open as they
// were saved, and their fixes can still be run.
func (s *uiServer) load() {
	entries, err := os.ReadDir(s.opt.dir)
	if err != nil {
		return
	}
	var found []*uiScan
	for _, e := range entries {
		if !e.IsDir() || !uiID.MatchString(e.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.opt.dir, e.Name(), "scan.json"))
		if err != nil {
			continue
		}
		var sc uiScan
		if json.Unmarshal(data, &sc) != nil || sc.ID != e.Name() || (sc.State != "done" && sc.State != "failed") {
			continue
		}
		sc.fixes = map[int]*fixRun{}
		found = append(found, &sc)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Queued.After(found[j].Queued) })
	for i, sc := range found {
		if i >= uiKept {
			break
		}
		s.scans[sc.ID] = sc
		s.order = append(s.order, sc.ID)
	}
}

func (s *uiServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("POST /api/scans", s.start)
	mux.HandleFunc("POST /api/scans/{id}/cancel", s.cancel)
	mux.HandleFunc("GET /scan/{id}/{$}", s.report)
	mux.HandleFunc("POST /scan/{id}/ask", s.ask)
	mux.HandleFunc("POST /scan/{id}/fix", s.fix)
	mux.HandleFunc("GET /scan/{id}/fix/{rank}", s.fixStatus)
	mux.HandleFunc("GET /scan/{id}/fixes", s.fixStatus)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		// A page on another site can make a browser send requests here
		// under a name it controls. Only this address is answered.
		if !s.hosts[r.Host] {
			http.Error(w, "not served under this name", http.StatusForbidden)
			return
		}
		// The address Krino printed carries the key once. It is traded
		// for a cookie this browser alone holds, and dropped from the
		// address so it is not left in the history or copied about.
		if t := r.URL.Query().Get("t"); t != "" && r.Method == http.MethodGet && r.URL.Path == "/" {
			if !s.allowed(t) {
				http.Error(w, "Open the full address Krino printed, including the part after ?t=", http.StatusForbidden)
				return
			}
			setSession(w, s.token)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		c, err := r.Cookie(uiCookie)
		if err != nil || !s.allowed(c.Value) {
			http.Error(w, "Open the full address Krino printed when the console started, including the part after ?t=", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			// Anything that changes something must come from the
			// console's own page, as JSON, and say so.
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

func (s *uiServer) allowed(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *uiServer) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *uiServer) refuse(w http.ResponseWriter, status int, why string) {
	s.reply(w, status, map[string]string{"error": why})
}

func (s *uiServer) home(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(uiHome)
}

// cannotFix says why fixes cannot be run from here, or nothing.
func (s *uiServer) cannotFix() string {
	switch {
	case s.opt.ansible == "" && s.opt.podman == "":
		return "To run fixes from here, install Ansible and Podman on this machine. The playbook is saved with the scan either way."
	case s.opt.ansible == "":
		return "To run fixes from here, install Ansible on this machine. The playbook is saved with the scan either way."
	case s.opt.podman == "":
		return "To run fixes from here, install Podman on this machine. The playbook is saved with the scan either way."
	}
	return ""
}

func (s *uiServer) state(w http.ResponseWriter, _ *http.Request) {
	type named struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	out := struct {
		User       string    `json:"user"`
		Scans      []*uiScan `json:"scans"`
		Clusters   []named   `json:"clusters"`
		Registries []named   `json:"registries"`
		CannotFix  string    `json:"cannot_fix,omitempty"`
		Model      string    `json:"model,omitempty"`
		Dir        string    `json:"dir"`
	}{User: s.user, Scans: []*uiScan{}, Clusters: []named{}, Registries: []named{}, CannotFix: s.cannotFix(), Dir: s.opt.dir}
	if s.opt.client != nil {
		out.Model = s.opt.client.Describe().Model
	}
	if all, err := integrationStore(s.opt.file).List(); err == nil {
		for _, in := range all {
			switch in.Kind {
			case integrate.KindModel:
			case integrate.KindRegistry:
				out.Registries = append(out.Registries, named{in.Name, string(in.Kind)})
			default:
				out.Clusters = append(out.Clusters, named{in.Name, string(in.Kind)})
			}
		}
	}
	s.mu.Lock()
	for _, id := range s.order {
		c := *s.scans[id]
		out.Scans = append(out.Scans, &c)
	}
	s.mu.Unlock()
	s.reply(w, http.StatusOK, out)
}

// target checks what the reader asked to scan and turns it into the
// arguments of an assessment. Nothing typed into the page can become an
// option: an image is a validated reference, and a cluster or registry is
// one an administrator has already added by name.
func (s *uiServer) target(kind, name string) ([]string, error) {
	name = strings.TrimSpace(name)
	switch kind {
	case "image":
		if path, ok := collect.ArchivePath(name); ok {
			info, err := os.Stat(path)
			if !filepath.IsAbs(path) || err != nil || !info.Mode().IsRegular() {
				return nil, errors.New("an image file is named by its full path, for example docker-archive:/home/you/app.tar, and must be a file you can read")
			}
			return []string{name}, nil
		}
		if strings.HasPrefix(name, "-") {
			return nil, errors.New("that is not an image name")
		}
		if err := verify.ValidateImageRef(name); err != nil {
			return nil, fmt.Errorf("that is not an image name Krino can scan: %w. An image looks like registry.example.com/team/app:1.2", err)
		}
		return []string{name}, nil
	case "cluster", "registry":
		in, err := integrationStore(s.opt.file).Get(name)
		if err != nil {
			return nil, fmt.Errorf("there is no %s called %q. An administrator adds one with krino integrate add", kind, name)
		}
		isRegistry := in.Kind == integrate.KindRegistry
		if in.Kind == integrate.KindModel || isRegistry != (kind == "registry") {
			return nil, fmt.Errorf("%q is not a %s", name, kind)
		}
		if kind == "registry" {
			return []string{"--registry", in.Name}, nil
		}
		args := []string{"--cluster", in.Name}
		if s.opt.policies {
			args = append(args, "--include-network-policies")
		}
		return args, nil
	}
	return nil, errors.New("choose an image, a cluster or a registry")
}

func (s *uiServer) start(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind   string `json:"kind"`
		Target string `json:"target"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, uiBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read that request.")
		return
	}
	if _, err := s.target(in.Kind, in.Target); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not start the scan.")
		return
	}
	sc := &uiScan{ID: hex.EncodeToString(raw), Target: strings.TrimSpace(in.Target), Kind: in.Kind, State: "queued", Queued: time.Now().UTC(), fixes: map[int]*fixRun{}}
	s.mu.Lock()
	select {
	case s.queue <- sc:
	default:
		s.mu.Unlock()
		s.refuse(w, http.StatusTooManyRequests, "Too many scans are waiting. Let some finish first.")
		return
	}
	s.scans[sc.ID] = sc
	s.order = append([]string{sc.ID}, s.order...)
	if len(s.order) > uiKept {
		for _, old := range s.order[uiKept:] {
			delete(s.scans, old)
		}
		s.order = s.order[:uiKept]
	}
	s.mu.Unlock()
	s.reply(w, http.StatusAccepted, map[string]string{"id": sc.ID})
}

func (s *uiServer) find(r *http.Request) *uiScan {
	id := r.PathValue("id")
	if !uiID.MatchString(id) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scans[id]
}

func (s *uiServer) cancel(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		s.refuse(w, http.StatusNotFound, "That scan is not here.")
		return
	}
	s.mu.Lock()
	switch sc.State {
	case "queued":
		sc.State, sc.Error, sc.Finished = "failed", "Cancelled before it started.", time.Now().UTC()
	case "running":
		if sc.cancel != nil {
			sc.cancel()
		}
	}
	s.mu.Unlock()
	s.reply(w, http.StatusOK, map[string]string{"state": "cancelling"})
}

// work runs the scans, one at a time: a scan can hold gigabytes of advisory
// data, and two at once would only finish later.
func (s *uiServer) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case sc := <-s.queue:
			s.runScan(ctx, sc)
		}
	}
}

// progress keeps the last line a scan printed, for the list.
type progress struct {
	s  *uiServer
	sc *uiScan
}

func (p progress) Write(b []byte) (int, error) {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if len(line) > 400 {
			line = line[:400]
		}
		if after, ok := strings.CutPrefix(line, "could not scan: "); ok {
			p.sc.why = after
		}
		if line != "" {
			p.sc.Progress = line
		}
	}
	return len(b), nil
}

func (s *uiServer) runScan(parent context.Context, sc *uiScan) {
	s.mu.Lock()
	if sc.State != "queued" {
		s.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(parent, uiScanMax)
	sc.State, sc.cancel, sc.Progress = "running", cancel, "starting"
	s.mu.Unlock()
	defer cancel()

	dir := filepath.Join(s.opt.dir, sc.ID)
	fail := func(err error) {
		why := err.Error()
		if ctx.Err() != nil {
			why = "Cancelled."
		}
		s.mu.Lock()
		if sc.why != "" && ctx.Err() == nil {
			why += ": " + sc.why
		}
		sc.State, sc.Error, sc.Finished, sc.Progress = "failed", upperInitial(why), time.Now().UTC(), ""
		s.mu.Unlock()
		s.save(sc, nil)
		fmt.Fprintf(s.log, "scan of %s: failed\n", sc.Kind)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail(err)
		return
	}
	target, err := s.target(sc.Kind, sc.Target)
	if err != nil {
		fail(err)
		return
	}
	args := append(target, "--report", "", "--db", s.opt.db, "--output", filepath.Join(dir, "bundle.json"))
	if s.opt.file != "" {
		args = append(args, "--file", s.opt.file)
	}
	var rep *plain.Report
	err = s.run(ctx, args, progress{s, sc}, func(r *plain.Report) error { rep = r; return nil })
	if err == nil && rep == nil {
		err = errors.New("the scan produced no report")
	}
	if err != nil {
		fail(err)
		return
	}
	// The playbooks are written now and kept with the scan. None is run
	// until the reader asks for that fix.
	wrote := playbook.Render(rep, time.Now().UTC())
	books := wrote.ByRank
	fixes := filepath.Join(dir, "fixes")
	if err := os.MkdirAll(fixes, 0o700); err != nil {
		fail(err)
		return
	}
	for _, f := range wrote.Files {
		data := f.Data
		if err := fileguard.Replace(filepath.Join(fixes, f.Name), func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
			fail(err)
			return
		}
	}
	page, err := s.page(sc, rep, books)
	if err != nil {
		fail(err)
		return
	}
	s.mu.Lock()
	sc.rep, sc.Playbooks = rep, books
	sc.State, sc.Finished, sc.Progress = "done", time.Now().UTC(), ""
	sc.Headline = strings.TrimPrefix(rep.Headline, rep.Scope+": ")
	sc.Counts = map[string]int{}
	for b, n := range rep.Counts.ByBucket {
		sc.Counts[string(b)] = n
	}
	sc.FixNow = rep.Counts.ByBucket[plain.FixNow] + rep.Counts.UnsafeModels + rep.Counts.ChangedModels
	sc.Gaps = len(rep.Gaps)
	if s.opt.client != nil {
		sc.chat = &chatServer{rep: rep, client: s.opt.client, sendNames: s.opt.sendNames, token: s.token,
			hosts: s.hosts, origins: s.origins, slots: make(chan struct{}, chatAtOnce), log: s.log}
	}
	s.mu.Unlock()
	s.save(sc, page)
	fmt.Fprintf(s.log, "scan of %s: finished\n", sc.Kind)
}

// page renders a scan's report with what the console adds to it.
func (s *uiServer) page(sc *uiScan, rep *plain.Report, books map[int]string) ([]byte, error) {
	runnable := map[int]bool{}
	for rank := range books {
		runnable[rank] = true
	}
	var chat *plain.Chat
	if s.opt.client != nil {
		chat = &plain.Chat{Token: s.token, Description: s.opt.client.Describe(), NamesSent: s.opt.sendNames}
	}
	var b strings.Builder
	err := plain.WritePage(&b, rep, 10, chat, &plain.Console{Runnable: runnable, CannotRun: s.cannotFix(), User: s.user})
	return []byte(b.String()), err
}

// save keeps a finished scan, so it is still listed the next time the
// console starts. The files are private to whoever ran it: they name
// images and what is wrong with them.
func (s *uiServer) save(sc *uiScan, page []byte) {
	dir := filepath.Join(s.opt.dir, sc.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	s.mu.Lock()
	meta, err := json.MarshalIndent(sc, "", " ")
	s.mu.Unlock()
	if err == nil {
		_ = fileguard.Replace(filepath.Join(dir, "scan.json"), func(w io.Writer) error { _, err := w.Write(meta); return err })
	}
	if page != nil {
		_ = fileguard.Replace(filepath.Join(dir, "report.html"), func(w io.Writer) error { _, err := w.Write(page); return err })
	}
}

func (s *uiServer) report(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	state, rep, books := sc.State, sc.rep, sc.Playbooks
	s.mu.Unlock()
	if state != "done" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	var page []byte
	var err error
	if rep != nil {
		// Rendered each time, so it says what can be run here now.
		page, err = s.page(sc, rep, books)
	} else {
		// A scan from an earlier run of the console: shown as saved.
		page, err = os.ReadFile(filepath.Join(s.opt.dir, sc.ID, "report.html"))
	}
	if err != nil {
		http.Error(w, "That report could not be opened.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page)
}

func (s *uiServer) ask(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		s.refuse(w, http.StatusNotFound, "That scan is not here.")
		return
	}
	s.mu.Lock()
	chat := sc.chat
	s.mu.Unlock()
	if chat == nil {
		s.refuse(w, http.StatusOK, "This report was made in an earlier run of the console, or no model is connected. Scan again to ask about it.")
		return
	}
	chat.serveAsk(w, r)
}

func (s *uiServer) fixStatus(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		s.refuse(w, http.StatusNotFound, "That scan is not here.")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if raw := r.PathValue("rank"); raw != "" {
		rank, err := strconv.Atoi(raw)
		f := sc.fixes[rank]
		if err != nil || f == nil {
			s.refuse(w, http.StatusNotFound, "That fix has not been run.")
			return
		}
		s.reply(w, http.StatusOK, f.view())
		return
	}
	all := map[string]fixRun{}
	for rank, f := range sc.fixes {
		all[strconv.Itoa(rank)] = f.view()
	}
	s.reply(w, http.StatusOK, all)
}

// view is a fix as the page shows it. The log is sent once it has ended.
func (f *fixRun) view() fixRun {
	v := fixRun{State: f.State, Step: f.Step, Summary: f.Summary, Error: f.Error, Started: f.Started, Finished: f.Finished}
	if f.State != "running" {
		v.Log = strings.Join(f.lines, "\n")
	}
	return v
}

func (s *uiServer) fix(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		s.refuse(w, http.StatusNotFound, "That scan is not here.")
		return
	}
	var in struct {
		Rank int `json:"rank"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, uiBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read that request.")
		return
	}
	if why := s.cannotFix(); why != "" {
		s.refuse(w, http.StatusConflict, why)
		return
	}
	s.mu.Lock()
	file, ok := sc.Playbooks[in.Rank]
	running := sc.fixes[in.Rank] != nil && sc.fixes[in.Rank].State == "running"
	s.mu.Unlock()
	// The playbook is one Krino wrote for this scan, found by its place in
	// the plan. Nothing in the request names a file.
	path := filepath.Join(s.opt.dir, sc.ID, "fixes", file)
	if !ok || filepath.Base(file) != file {
		s.refuse(w, http.StatusNotFound, "Krino has no playbook for that step. It needs a person.")
		return
	}
	if _, err := os.Stat(path); err != nil {
		s.refuse(w, http.StatusNotFound, "The playbook for that step is no longer saved. Scan again.")
		return
	}
	if running {
		s.refuse(w, http.StatusConflict, "That fix is already running.")
		return
	}
	select {
	case s.fixing <- struct{}{}:
	default:
		s.refuse(w, http.StatusConflict, "Another fix is running. Each one builds an image, so they run one at a time.")
		return
	}
	f := &fixRun{State: "running", Step: "starting", Started: time.Now().UTC()}
	s.mu.Lock()
	sc.fixes[in.Rank] = f
	s.mu.Unlock()
	go func() {
		defer func() { <-s.fixing }()
		s.runFix(f, path)
		s.mu.Lock()
		state := f.State
		s.mu.Unlock()
		fmt.Fprintf(s.log, "fix %d: %s\n", in.Rank, state)
	}()
	s.reply(w, http.StatusAccepted, map[string]string{"state": "running"})
}

var (
	ansibleTask = regexp.MustCompile(`^TASK \[(.+)\] \*+$`)
	ansibleMsg  = regexp.MustCompile(`^\s+"(.*)",?$`)
)

// runFix carries out one playbook as the person running the console, and
// follows it. The playbook does the work and the proving; this only starts
// it and reads what it says.
func (s *uiServer) runFix(f *fixRun, path string) {
	ctx, cancel := context.WithTimeout(context.Background(), uiFixMax)
	defer cancel()
	vars := map[string]any{"krino_bin": s.self}
	if len(s.opt.buildOptions) > 0 {
		vars["krino_build_options"] = s.opt.buildOptions
	}
	if s.opt.allowRoot && os.Geteuid() == 0 {
		vars["krino_allow_root"] = true
	}
	extra, _ := json.Marshal(vars)
	env := append(os.Environ(), "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0", "ANSIBLE_STDOUT_CALLBACK=default", "ANSIBLE_RETRY_FILES_ENABLED=0", "KRINO_DB="+s.opt.db)
	cmd, out, err := startPlaybook(ctx, s.opt.ansible, path, string(extra), env)
	end := func(state, why string) {
		s.mu.Lock()
		f.State, f.Error, f.Finished, f.Step = state, why, time.Now().UTC(), ""
		s.mu.Unlock()
	}
	if err != nil {
		end("failed", "The playbook could not be started: "+err.Error()+".")
		return
	}
	said, failure := false, ""
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		s.mu.Lock()
		f.lines = append(f.lines, line)
		if len(f.lines) > uiLogKeep {
			f.lines = f.lines[len(f.lines)-uiLogKeep:]
		}
		switch m := ansibleTask.FindStringSubmatch(line); {
		case m != nil:
			f.Step, said = m[1], m[1] == "Say what happened"
		case said:
			if m := ansibleMsg.FindStringSubmatch(line); m != nil {
				// The playbook speaks to someone running it by hand;
				// its setting names mean nothing on this page.
				said := strings.ReplaceAll(m[1], `\"`, `"`)
				said = strings.TrimSuffix(said, " Set krino_push_to to publish it.")
				f.Summary = append(f.Summary, said)
			}
		case strings.HasPrefix(line, "fatal: "):
			failure = ansibleFailure(line)
		}
		s.mu.Unlock()
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			failure = "It took longer than Krino allows a fix and was stopped."
		}
		if failure == "" {
			failure = "The playbook stopped with an error. The log has the detail."
		}
		s.mu.Lock()
		f.Summary = nil
		s.mu.Unlock()
		end("failed", failure)
		return
	}
	end("done", "")
}

// ansibleFailure takes the reason out of the line Ansible prints when a
// task fails.
func ansibleFailure(line string) string {
	_, rest, ok := strings.Cut(line, "=> ")
	if !ok {
		return ""
	}
	var v struct {
		Msg any `json:"msg"`
	}
	if json.Unmarshal([]byte(rest), &v) != nil {
		return ""
	}
	if msg, ok := v.Msg.(string); ok {
		if len(msg) > 1200 {
			msg = msg[:1200] + "…"
		}
		return strings.TrimSpace(msg)
	}
	return ""
}
