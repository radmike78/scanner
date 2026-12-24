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
	"net"
	"net/http"
	"net/url"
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
	"sync/atomic"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/access"
	"github.com/radmike78/scanner/pkg/collect"
	plain "github.com/radmike78/scanner/pkg/explain"
	"github.com/radmike78/scanner/pkg/integrate"
	"github.com/radmike78/scanner/pkg/model"
	"github.com/radmike78/scanner/pkg/notify"
	"github.com/radmike78/scanner/pkg/playbook"
	"github.com/radmike78/scanner/pkg/verify"
)

// The console is Krino in a browser: name something to scan, read what was
// found, and carry out a fix. It is the same scan and the same report as
// krino assess, and the same playbooks as --ansible, with a page in front.
//
// Started plainly, it is served to this machine only, to the person who
// started it. Once people have been given accounts it asks each of them to
// sign in, and lets each do what their role allows: see ui_access.go.
//
// Either way it runs as whoever started it. Nothing in it needs root, and it
// refuses to start as root unless told to. A fix is never run until someone
// allowed to asks for that fix and confirms it, and no fix publishes or
// deploys anything.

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
	ID     string `json:"id"`
	Target string `json:"target"`
	Kind   string `json:"kind"` // image, cluster or registry
	// By is who asked for the scan.
	By string `json:"by,omitempty"`
	// Options are what was chosen under "More options", when anything was.
	Options  *scanOptions `json:"options,omitempty"`
	State    string       `json:"state"`
	Queued   time.Time    `json:"queued"`
	Finished time.Time    `json:"finished,omitzero"`
	// Progress is the last thing the scan said it was doing.
	Progress string `json:"progress,omitempty"`
	Error    string `json:"error,omitempty"`
	// What it found, for the list.
	Headline string         `json:"headline,omitempty"`
	Counts   map[string]int `json:"counts,omitempty"`
	FixNow   int            `json:"fix_now"`
	Gaps     int            `json:"gaps"`
	// Credentials and Harm are what was found that is not a vulnerability:
	// credentials whose form leaves no doubt, and signs of harm.
	Credentials int `json:"credentials"`
	Harm        int `json:"signs_of_harm"`
	// Repeat names the repeating scan this one belongs to, and New counts
	// what it found that the check before it did not. Compared says there
	// was a check before it to compare with.
	// Accepted counts vulnerabilities left out because someone accepted
	// the risk for now.
	Accepted int `json:"accepted,omitempty"`
	// Libraries counts the libraries in one image that have a published
	// fix, which can be proposed where the application is built from.
	Libraries int    `json:"libraries,omitempty"`
	Repeat    string `json:"repeat,omitempty"`
	New       int    `json:"new"`
	Compared  bool   `json:"compared,omitempty"`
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
	// public is the address people open when the console is shared.
	public *url.URL
	// cert and key serve HTTPS directly. proxied says a proxy in front
	// does, and is trusted to say where a request came from.
	cert, key string
	proxied   bool
	// lockProviders keeps identity providers to the command line.
	lockProviders bool
}

type uiServer struct {
	opt     uiOptions
	token   string
	hosts   map[string]bool
	origins map[string]bool
	user    string
	self    string
	log     io.Writer
	// chatKey ties a question to a report page this run served.
	chatKey string

	// shared is set once people have accounts: everyone signs in, and
	// the address Krino prints no longer lets anyone in by itself.
	shared   bool
	secure   bool
	acc      *access.Store
	sessions *access.Sessions
	limiter  *access.Limiter
	activity *access.Activity
	// prov is the identity providers as they are set up now. It is
	// replaced whole when they change, so a request sees one consistent set.
	prov atomic.Pointer[uiProviders]
	// base is the console's own address, which providers send people back to.
	base string
	// sync is what was last learned from the providers about their groups.
	sync uiSync
	// connecting holds the one change to the connections at a time.
	connecting sync.Mutex

	// papersMu guards the history of what was found.
	papersMu sync.Mutex
	mu       sync.Mutex
	scans    map[string]*uiScan
	order    []string // newest first
	queue    chan *uiScan
	// fixing holds the one fix allowed to run at a time: each builds an image.
	fixing chan struct{}
	// run carries out a scan. It is assess, replaced in tests.
	run func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error

	// alerts are where to tell people about what a scan found, sender is
	// what tells them, and sending counts the announcements under way.
	alerts  *notify.Store
	sender  *notify.Sender
	sending sync.WaitGroup
	// repeats are the scans that run again by themselves.
	repeats *uiRepeats
	// proposing lets one pull request be proposed at a time.
	proposing sync.Mutex
}

func uiCmd(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "user":
			return uiUserCmd(args[1:])
		case "provider":
			return uiProviderCmd(args[1:])
		case "role":
			return uiRoleCmd(args[1:])
		case "group":
			return uiGroupCmd(args[1:])
		case "permissions":
			return uiPermissionsCmd()
		case "settings":
			return uiSettingsCmd(os.Stdout, args[1:])
		case "activity":
			return uiActivityCmd(os.Stdout, args[1:])
		case "repeat":
			return uiRepeatCmd(os.Stdout, args[1:])
		case "papers":
			return uiPapersCmd(os.Stdout, args[1:])
		case "scans":
			return uiScansCmd(os.Stdout, args[1:])
		}
	}
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:0", "the address to serve the console on; other machines can be served only once people sign in, over HTTPS")
	public := fs.String("public-url", "", "the address people open when the console is shared, for example https://krino.example.com")
	cert := fs.String("tls-cert", "", "certificate file, to serve HTTPS directly")
	key := fs.String("tls-key", "", "private key file for --tls-cert")
	proxied := fs.Bool("behind-proxy", false, "a proxy in front of the console ends HTTPS, and is trusted to say where each request came from")
	dir := fs.String("dir", "", "where scans and their fixes are kept (default: ~/.local/state/krino/console)")
	path := fs.String("file", "", "integrations file")
	dbDir := fs.String("db", defaultDBDir(), "directory holding the advisory archives")
	modelName := fs.String("model", "", "your own AI model connection, to ask about what a report shows (krino integrate add model ...); no model is used unless named")
	policies := fs.Bool("include-network-policies", false, "when scanning a cluster, also read which network policies select each workload; the credential needs permission to list them")
	allowRoot := fs.Bool("allow-root", false, "start even as root, and let fixes run as root; not recommended")
	lock := fs.Bool("lock-providers", false, "let identity providers be set up only from the command line, not from the Administration page")
	var build multiFlag
	fs.Var(&build, "build-option", "an extra option for podman build when a fix is run, for unusual networks (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: krino ui [--addr 127.0.0.1:PORT] [--model NAME]\n       krino ui user add|list|role|password|disable|enable|remove ...\n       krino ui role add|change|list|remove ...\n       krino ui group add|change|list|remove ...\n       krino ui permissions\n       krino ui provider add|list|show|check|remove ...")
	}
	if os.Geteuid() == 0 && !*allowRoot {
		return errors.New("the console does not run as root. Start it as your own user; if a fix needs more privileges, an administrator can run its playbook with krino_become")
	}
	for _, o := range build {
		if !strings.HasPrefix(o, "--") || strings.ContainsAny(o, " \t\n") {
			return fmt.Errorf("--build-option %q is not a single podman option such as --network=host", o)
		}
	}
	opt := uiOptions{file: *path, db: *dbDir, buildOptions: build, allowRoot: *allowRoot, policies: *policies, cert: *cert, key: *key, proxied: *proxied, lockProviders: *lock}
	var err error
	if opt.dir, err = uiDir(*dir); err != nil {
		return err
	}
	if err := os.MkdirAll(opt.dir, 0o700); err != nil {
		return err
	}
	if (opt.cert == "") != (opt.key == "") {
		return errors.New("--tls-cert and --tls-key are given together")
	}
	if *public != "" {
		u, err := url.Parse(*public)
		if err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("--public-url %q is not an address such as https://krino.example.com", *public)
		}
		if u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname())) {
			return errors.New("--public-url starts with https://: people's passwords are not sent over plain HTTP")
		}
		opt.public = u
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

	ln, err := uiListen(*addr, opt)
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
	go s.keepInStep(ctx)
	go s.keepRepeating(ctx)

	if s.shared {
		fmt.Fprintf(os.Stderr, "Krino console. People sign in at:\n\n  %s\n\n", url)
		fmt.Fprintf(os.Stderr, "Each person can do what their role allows. Scans and fixes run on this machine as %s. Nothing is published or deployed. Press Ctrl-C to stop.\n", s.user)
		s.checkProviders(ctx, os.Stderr)
	} else {
		fmt.Fprintf(os.Stderr, "Krino console, for %s on this machine only:\n\n  %s\n\n", s.user, url)
		fmt.Fprintln(os.Stderr, "Scans and fixes run as you. Nothing is published or deployed. Press Ctrl-C to stop.")
		fmt.Fprintln(os.Stderr, "To let other people sign in, each with a role: krino ui user add NAME --role admin")
	}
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
	if opt.cert != "" {
		err = serveTLS(srv, ln, opt.cert, opt.key)
	} else {
		err = srv.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// uiDirectory is a directory people sign in against with a password, and
// uiSAML a provider that posts back a signed statement. They are what
// pkg/access provides, named here so the console can be tested without one.
type uiDirectory interface {
	Name() string
	SignIn(ctx context.Context, name, password string) (access.Identity, error)
	Check(ctx context.Context) (int, error)
	Lookup(ctx context.Context, name string) (access.Identity, bool, error)
	Groups(ctx context.Context) (list []access.DirectoryGroup, more bool, err error)
}

// uiProviders is one set of identity providers, ready to sign people in.
type uiProviders struct {
	list []access.Provider
	oidc map[string]*access.OIDC
	saml map[string]uiSAML
	ldap []uiDirectory
	// broken says why a provider that is set up cannot be used, by name.
	broken map[string]string
}

func (s *uiServer) provs() *uiProviders { return s.prov.Load() }

type uiSAML interface {
	Begin() (addr, binding string, err error)
	Receive(response, relay string) (string, error)
	Claim(ticket, binding string) (access.Identity, error)
	Metadata() []byte
	Expires() time.Time
}

// checkProviders tries each identity provider once at start, so that a
// wrong setting is seen by whoever runs the console and not first by
// somebody trying to sign in.
func (s *uiServer) checkProviders(ctx context.Context, w io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for name, p := range s.provs().oidc {
		if err := p.Check(ctx); err != nil {
			fmt.Fprintf(w, "Sign-in through %q is not working yet: %v\n", name, err)
		}
	}
	for _, p := range s.provs().ldap {
		if _, err := p.Check(ctx); err != nil {
			fmt.Fprintf(w, "Sign-in through the directory %q is not working yet: %v\n", p.Name(), err)
		}
	}
	for name, p := range s.provs().saml {
		if left := time.Until(p.Expires()); left < 30*24*time.Hour {
			fmt.Fprintf(w, "The certificate %q signs with runs out on %s. When the provider replaces it, set the provider up again.\n", name, p.Expires().Format("2 January 2006"))
		}
	}
}

// uiDir is where the console keeps its scans, its accounts and its record
// of who did what.
func uiDir(dir string) (string, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".local", "state", "krino", "console")
	}
	return dir, nil
}

func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// uiListen opens the console's address. Other machines are served only
// when everything that makes that safe is in place: people sign in, the
// address they open is known, and the connection is HTTPS.
func uiListen(addr string, opt uiOptions) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("--addr %q is not host:port", addr)
	}
	if !loopbackHost(host) {
		shared, err := (&access.Store{Path: filepath.Join(opt.dir, uiAccessFile)}).InUse()
		switch {
		case err != nil:
			return nil, err
		case !shared:
			return nil, errors.New("the console is served to other machines only once people have accounts to sign in with. Add the first: krino ui user add NAME --role admin")
		case opt.public == nil:
			return nil, errors.New("serving other machines needs --public-url, the https address people will open")
		case opt.cert == "" && !opt.proxied:
			return nil, errors.New("serving other machines needs HTTPS: give --tls-cert and --tls-key, or --behind-proxy when a proxy in front ends HTTPS")
		}
	}
	return net.Listen("tcp", addr)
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
	s := &uiServer{opt: opt, token: hex.EncodeToString(raw), chatKey: rand.Text(), hosts: map[string]bool{}, origins: map[string]bool{},
		log: &lockedWriter{w: log}, scans: map[string]*uiScan{}, queue: make(chan *uiScan, uiQueue), fixing: make(chan struct{}, 1)}
	s.run = func(ctx context.Context, args []string, log io.Writer, done func(*plain.Report) error) error {
		return assess(args, assessRun{ctx: ctx, log: log, done: done})
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return nil, "", err
	}
	scheme := "http"
	if opt.cert != "" {
		scheme = "https"
	}
	if opt.public != nil {
		// People reach the console under one name, and only requests
		// made under that name are answered.
		scheme = opt.public.Scheme
		s.hosts[opt.public.Host] = true
		s.origins[scheme+"://"+opt.public.Host] = true
	} else {
		for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
			s.hosts[h+":"+port] = true
			s.origins[scheme+"://"+h+":"+port] = true
		}
	}
	s.secure = scheme == "https"
	if err := s.openAccess(scheme, host, port); err != nil {
		return nil, "", err
	}
	s.user = "you"
	if u, err := user.Current(); err == nil && u.Username != "" {
		s.user = u.Username
	}
	if s.self, err = os.Executable(); err != nil {
		return nil, "", err
	}
	s.load()
	s.alerts = &notify.Store{Path: filepath.Join(opt.dir, "alerts.json")}
	s.sender = &notify.Sender{}
	s.repeats = loadRepeats(filepath.Join(opt.dir, "repeats.json"))
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	at := scheme + "://" + host + ":" + port
	if opt.public != nil {
		at = scheme + "://" + opt.public.Host
	}
	if s.shared {
		return s, at + "/", nil
	}
	return s, at + "/?t=" + s.token, nil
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

func (s *uiServer) state(w http.ResponseWriter, r *http.Request) {
	sess := who(r)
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
		// Repositories are the connected source repositories, for whoever
		// may propose library updates to them.
		Repositories []string `json:"repositories"`
		Model        string   `json:"model,omitempty"`
		Dir          string   `json:"dir,omitempty"`
		Me           uiMe     `json:"me"`
		// Shared says people sign in; otherwise it is one person's own.
		Shared bool `json:"shared"`
	}{User: s.user, Scans: []*uiScan{}, Clusters: []named{}, Registries: []named{}, CannotFix: s.cannotFix(), Me: s.me(sess), Shared: s.shared}
	if sess.Can(access.Connect) {
		// Where things are kept on the server is for whoever runs it.
		out.Dir = s.opt.dir
	}
	out.Repositories = []string{}
	if sess.Can(access.Fix) {
		out.Repositories = s.sources()
	}
	if s.opt.client != nil {
		out.Model = s.opt.client.Describe().Model
	}
	if all, err := integrationStore(s.opt.file).List(); err == nil && sess.Can(access.ScanConnected) {
		for _, in := range all {
			switch in.Kind {
			case integrate.KindModel, integrate.KindGitHub:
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
	args, err := scanTarget(kind, name, s.opt.file, s.opt.policies)
	if err != nil {
		return nil, err
	}
	// An image file is read by the account the console runs as, so it is
	// checked here, where that account is the one looking.
	if path, ok := collect.ArchivePath(strings.TrimSpace(name)); ok && kind == "image" {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return nil, errors.New(archiveForm)
		}
	}
	return args, nil
}

const archiveForm = "an image file is named by its full path, for example docker-archive:/home/you/app.tar, and must be a file you can read"

// scanTarget checks that something can be scanned, and returns how to ask
// krino assess for it. file is the integrations file, policies whether a
// cluster's network policies are read too.
func scanTarget(kind, name, file string, policies bool) ([]string, error) {
	name = strings.TrimSpace(name)
	switch kind {
	case "image":
		if path, ok := collect.ArchivePath(name); ok {
			// Whether the file is there is checked by whoever will read
			// it: the console, when it scans.
			if !filepath.IsAbs(path) {
				return nil, errors.New(archiveForm)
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
		in, err := integrationStore(file).Get(name)
		if err != nil {
			return nil, fmt.Errorf("there is no %s called %q. An administrator adds one with krino integrate add", kind, name)
		}
		isRegistry := in.Kind == integrate.KindRegistry
		if in.Kind == integrate.KindModel || in.Kind == integrate.KindGitHub || isRegistry != (kind == "registry") {
			return nil, fmt.Errorf("%q is not a %s", name, kind)
		}
		if kind == "registry" {
			return []string{"--registry", in.Name}, nil
		}
		args := []string{"--cluster", in.Name}
		if policies {
			args = append(args, "--include-network-policies")
		}
		return args, nil
	}
	return nil, errors.New("choose an image, a cluster or a registry")
}

func (s *uiServer) start(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind    string       `json:"kind"`
		Target  string       `json:"target"`
		Options *scanOptions `json:"options"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, uiBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.refuse(w, http.StatusBadRequest, "Krino could not read that request.")
		return
	}
	sess := who(r)
	// Scanning one image by name, and scanning everything in a connected
	// cluster or registry, are allowed separately.
	need := access.Scan
	if in.Kind != "image" {
		need = access.ScanConnected
	}
	if !sess.Can(need) {
		s.deny(w, r, need)
		return
	}
	if _, err := s.target(in.Kind, in.Target); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	if err := in.Options.tidy(in.Kind); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	sc, err := s.enqueue(in.Kind, in.Target, sess.Name, "", in.Options)
	switch {
	case errors.Is(err, errQueueFull):
		s.refuse(w, http.StatusTooManyRequests, "Too many scans are waiting. Let some finish first.")
		return
	case err != nil:
		s.refuse(w, http.StatusInternalServerError, "Krino could not start the scan.")
		return
	}
	s.note(r, "started a scan", sc.Kind+" "+sc.Target, "ok", strings.Join(sc.Options.args(), " "))
	s.reply(w, http.StatusAccepted, map[string]string{"id": sc.ID})
}

var errQueueFull = errors.New("too many scans are waiting")

// enqueue puts a scan in the queue. The caller has checked that it may be
// asked for and that its target is one Krino will scan. repeat names the
// repeating scan it belongs to, when it does.
func (s *uiServer) enqueue(kind, target, by, repeat string, opts *scanOptions) (*uiScan, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	sc := &uiScan{ID: hex.EncodeToString(raw), Target: strings.TrimSpace(target), Kind: kind, By: by, Repeat: repeat, Options: opts.kept(), State: "queued", Queued: time.Now().UTC(), fixes: map[int]*fixRun{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case s.queue <- sc:
	default:
		return nil, errQueueFull
	}
	s.scans[sc.ID] = sc
	s.order = append([]string{sc.ID}, s.order...)
	if len(s.order) > uiKept {
		for _, old := range s.order[uiKept:] {
			delete(s.scans, old)
		}
		s.order = s.order[:uiKept]
	}
	return sc, nil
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
	// People stop what they started. Stopping somebody else's scan is a
	// permission of its own.
	if sess := who(r); sc.By != sess.Name && !sess.Can(access.CancelScans) {
		s.note(r, "cancelled a scan", sc.Kind+" "+sc.Target, "refused", "started by someone else")
		s.refuse(w, http.StatusForbidden, "That scan was started by someone else, and you are not allowed to cancel other people's scans.")
		return
	}
	s.note(r, "cancelled a scan", sc.Kind+" "+sc.Target, "ok", "")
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
	// What was chosen under "More options" was checked when the scan was
	// asked for, and is checked again here: a scan kept from an earlier
	// run is read from a file.
	if err := sc.Options.tidy(sc.Kind); err != nil {
		fail(err)
		return
	}
	args = append(args, sc.Options.args()...)
	if s.opt.file != "" {
		args = append(args, "--file", s.opt.file)
	}
	// What somebody has accepted for now is left out of the plan and
	// listed on its own.
	// The console names its own list, or none: never another one.
	if path := s.acceptedStore().Path; fileExists(path) {
		args = append(args, "--accepted", path)
	} else {
		args = append(args, "--accepted", "none")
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
	// Three copies are kept, so the report still opens after a restart:
	// one for someone who may run fixes, one for someone who may not, and
	// one that stands alone as a file to download.
	var pages [3][]byte
	for i, reader := range []access.Session{{Allowed: access.Allowed{access.Fix: true}}, {}} {
		if pages[i], err = s.page(rep, books, reader); err != nil {
			fail(err)
			return
		}
	}
	var alone strings.Builder
	if err := plain.WritePage(&alone, rep, 10, nil, nil); err != nil {
		fail(err)
		return
	}
	pages[2] = []byte(alone.String())
	// What needs someone now, and what of it the last check of the same
	// thing did not find.
	urgent := urgentIn(rep)
	fresh, compared := s.compare(sc, urgent)
	// What follows a scan (saving it, recording what it found, telling
	// people) is counted from before the scan shows as done, so that
	// anything waiting for that work never looks before it has started.
	s.sending.Add(1)
	defer s.sending.Done()
	// Libraries with a published fix can be updated where the application
	// is built from. One image is one application.
	libraries := 0
	if sc.Kind == "image" {
		libraries = librariesIn(dir)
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
	sc.Libraries = libraries
	sc.Credentials, sc.Harm = rep.Counts.Credentials, rep.Counts.SignsOfHarm
	sc.Accepted = rep.Counts.Accepted
	if sc.Repeat != "" {
		sc.New, sc.Compared = len(fresh), compared
	}
	if s.opt.client != nil {
		sc.chat = &chatServer{rep: rep, client: s.opt.client, sendNames: s.opt.sendNames, token: s.chatKey,
			hosts: s.hosts, origins: s.origins, slots: make(chan struct{}, chatAtOnce), log: s.log}
	}
	s.mu.Unlock()
	s.save(sc, pages[:])
	s.observe(sc)
	fmt.Fprintf(s.log, "scan of %s: finished\n", sc.Kind)
	s.announce(sc, urgent, fresh, compared)
}

// uiPages are the names a scan's three saved pages are kept under.
var uiPages = [3]string{"report.html", "report-read.html", "report-file.html"}

// page renders a scan's report with what the console adds to it, for one
// reader: the button that runs a fix is there only for someone who may.
func (s *uiServer) page(rep *plain.Report, books map[int]string, reader access.Session) ([]byte, error) {
	runnable := map[int]bool{}
	for rank := range books {
		runnable[rank] = true
	}
	var chat *plain.Chat
	if s.opt.client != nil && reader.Can(access.AskModel) {
		chat = &plain.Chat{Token: s.chatKey, Description: s.opt.client.Describe(), NamesSent: s.opt.sendNames}
	}
	con := &plain.Console{Runnable: runnable, CannotRun: s.cannotFix(), User: s.user, Shared: s.shared}
	if !reader.Can(access.Fix) {
		con.NoFix = "Krino can carry this out. Running a fix needs an administrator."
	}
	var b strings.Builder
	err := plain.WritePage(&b, rep, 10, chat, con)
	return []byte(b.String()), err
}

// save keeps a finished scan, so it is still listed the next time the
// console starts. The files are private to whoever runs the console: they
// name images and what is wrong with them.
func (s *uiServer) save(sc *uiScan, pages [][]byte) {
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
	for i, page := range pages {
		_ = fileguard.Replace(filepath.Join(dir, uiPages[i]), func(w io.Writer) error { _, err := w.Write(page); return err })
	}
}

func (s *uiServer) report(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		http.NotFound(w, r)
		return
	}
	sess := who(r)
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
		// Rendered each time, so it says what this reader can run here now.
		page, err = s.page(rep, books, sess)
	} else {
		// A scan from an earlier run of the console: shown as saved, in
		// the copy for what this reader may do.
		name := uiPages[1]
		if sess.Can(access.Fix) {
			name = uiPages[0]
		}
		page, err = os.ReadFile(filepath.Join(s.opt.dir, sc.ID, name))
	}
	if err != nil {
		http.Error(w, "That report could not be opened. Scan again to see it.", http.StatusInternalServerError)
		return
	}
	s.note(r, "opened a report", sc.Kind+" "+sc.Target, "ok", "")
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
	// A fix changes something, so it is not started unless the record of
	// who asked for it can be written.
	sess, what := who(r), fmt.Sprintf("%s %s, step %d", sc.Kind, sc.Target, in.Rank)
	if !s.note(r, "started a fix", what, "ok", "") {
		s.refuse(w, http.StatusInternalServerError, "Krino could not write its record of who did what, so it did not start the fix.")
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
		state, why := f.State, f.Error
		s.mu.Unlock()
		outcome := "ok"
		if state != "done" {
			outcome = "failed"
		}
		_ = s.activity.Record(access.Event{Who: sess.Name, Role: sess.Label, Action: "fix finished", Target: what, Outcome: outcome, Detail: why})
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
	play := fixPlay{ansible: s.opt.ansible, self: s.self, db: s.opt.db, buildOptions: s.opt.buildOptions, allowRoot: s.opt.allowRoot}
	end := func(state, why string) {
		s.mu.Lock()
		f.State, f.Error, f.Finished, f.Step = state, why, time.Now().UTC(), ""
		s.mu.Unlock()
	}
	failure, err := play.run(ctx, path, func(line, step, said string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		f.lines = append(f.lines, line)
		if len(f.lines) > uiLogKeep {
			f.lines = f.lines[len(f.lines)-uiLogKeep:]
		}
		if step != "" {
			f.Step = step
		}
		if said != "" {
			if s.shared {
				// Nobody reading this owns the storage it is in.
				said = strings.Replace(said, "in your own Podman storage", "in the Podman storage of "+s.user+", the account Krino runs under", 1)
			}
			f.Summary = append(f.Summary, said)
		}
	})
	if err != nil {
		end("failed", "The playbook could not be started: "+err.Error()+".")
		return
	}
	if failure != "" {
		s.mu.Lock()
		f.Summary = nil
		s.mu.Unlock()
		end("failed", failure)
		return
	}
	end("done", "")
}

// fixPlay is what a run of one of Krino's playbooks needs, whether the
// console starts it or someone at a terminal does.
type fixPlay struct {
	ansible, self, db string
	buildOptions      []string
	allowRoot         bool
}

// run plays the playbook to its end. Each line Ansible prints is handed
// on as it comes, with the step it begins, if it begins one, and what the
// playbook says happened, if it is saying so. It returns why the fix
// failed, or nothing when it did not; the error is for a playbook that
// could not be started at all.
func (p fixPlay) run(ctx context.Context, path string, each func(line, step, said string)) (string, error) {
	vars := map[string]any{"krino_bin": p.self}
	if len(p.buildOptions) > 0 {
		vars["krino_build_options"] = p.buildOptions
	}
	if p.allowRoot && os.Geteuid() == 0 {
		vars["krino_allow_root"] = true
	}
	extra, _ := json.Marshal(vars)
	env := append(os.Environ(), "ANSIBLE_NOCOLOR=1", "ANSIBLE_FORCE_COLOR=0", "ANSIBLE_STDOUT_CALLBACK=default", "ANSIBLE_RETRY_FILES_ENABLED=0", "KRINO_DB="+p.db)
	cmd, out, err := startPlaybook(ctx, p.ansible, path, string(extra), env)
	if err != nil {
		return "", err
	}
	saying, failure := false, ""
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \t\r")
		step, said := "", ""
		switch m := ansibleTask.FindStringSubmatch(line); {
		case m != nil:
			step, saying = m[1], m[1] == "Say what happened"
		case saying:
			if m := ansibleMsg.FindStringSubmatch(line); m != nil {
				// The playbook speaks to someone running it by hand;
				// its setting names mean nothing to someone who is not.
				said = strings.ReplaceAll(m[1], `\"`, `"`)
				said = strings.TrimSuffix(said, " Set krino_push_to to publish it.")
			}
		case strings.HasPrefix(line, "fatal: "):
			failure = ansibleFailure(line)
		}
		each(line, step, said)
	}
	if err := cmd.Wait(); err != nil {
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			failure = "It took longer than Krino allows a fix and was stopped."
		case ctx.Err() != nil:
			failure = "It was stopped before it finished."
		case failure == "":
			failure = "The playbook stopped with an error. The log has the detail."
		}
		return failure, nil
	}
	return "", nil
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
