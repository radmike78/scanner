// Package apptrial manages a single, disposable two-person build exercise.
// The processor is the only client of the worker socket. It owns authentication.
// Neither the analyst nor reviewer can send a command, source file or destination.
package apptrial

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sync"
	"time"
)

const Socket = "/trials/run.sock"

type Action struct {
	Op      string `json:"op"`
	Ticket  string `json:"ticket"`
	Example string `json:"example,omitempty"`
}
type Event struct {
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	At     time.Time `json:"at"`
}
type Record struct {
	Build    *BuildScope `json:"build,omitempty"`
	BuildPin string      `json:"build_sha256,omitempty"`
	Project  *Project    `json:"project,omitempty"`
	Schema   string      `json:"schema"`
	Tenant   string      `json:"tenant"`
	Image    string      `json:"worker_sha256"`
	Revision string      `json:"revision"`
	Examples []string    `json:"examples"`
	Ticket   string      `json:"ticket"`
	Example  string      `json:"example,omitempty"`
	State    string      `json:"state"`
	Events   []Event     `json:"events"`
	Until    time.Time   `json:"until,omitzero"`
	Output   []byte      `json:"output,omitempty"`
}
type Envelope struct {
	Payload   []byte `json:"payload"`
	Public    []byte `json:"public_der"`
	Signature []byte `json:"signature"`
}

func hash(data []byte) string          { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func Fingerprint(public []byte) string { return hash(public) }
func actor(role, id string) string     { return hash([]byte("local-trial/" + role + "/" + id)) }

var hex = regexp.MustCompile("^[0-9a-f]{64}$")
var revision = regexp.MustCompile("^[0-9a-f]{40}$")

func (a Action) Allowed(role string) bool {
	if !hex.MatchString(a.Ticket) {
		return false
	}
	if a.Op == "request" {
		return role == "analyst" && (a.Example == "build" || a.Example == "resolve" || a.Example == "node" || a.Example == "regression" || a.Example == "java" || a.Example == "python" || a.Example == "python-regression" || a.Example == "kubernetes")
	}
	if a.Example != "" {
		return false
	}
	if a.Op == "cancel" {
		return role == "analyst" || role == "approver"
	}
	return role == "approver" && (a.Op == "approve" || a.Op == "reject" || a.Op == "clear")
}

// Verify checks the exact signed bytes before returning any observations.
// The caller obtains the public-key fingerprint separately from the worker.
func Verify(env Envelope, pin string) (Record, bool) {
	var r Record
	if !hex.MatchString(pin) || hash(env.Public) != pin || len(env.Payload) > 256<<10 {
		return r, false
	}
	k, err := x509.ParsePKIXPublicKey(env.Public)
	key, ok := k.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(key, env.Payload, env.Signature) {
		return r, false
	}
	if json.Unmarshal(env.Payload, &r, json.RejectUnknownMembers(true)) != nil || r.Schema != "krino.exercise/v1" || r.Tenant != "local" || !hex.MatchString(r.Image) || !hex.MatchString(r.Ticket) || !revision.MatchString(r.Revision) {
		return Record{}, false
	}
	return r, true
}

type Execute func(context.Context, string) ([]byte, error)
type Worker struct {
	build       *BuildScope
	buildPin    string
	construct   Build
	project     *Project
	expected    map[string]string
	nativeCheck func([]byte) bool
	mu          sync.Mutex
	key         ed25519.PrivateKey
	public      []byte
	current     Record
	run         Execute
	cancel      context.CancelFunc
}

func New(image, rev string, run Execute) (*Worker, error) {
	if !hex.MatchString(image) || !revision.MatchString(rev) || run == nil {
		return nil, fmt.Errorf("missing worker identity")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	w := &Worker{key: key, public: der, run: run}
	w.current.Image = image
	w.current.Revision = rev
	w.reset()
	return w, nil
}
func (w *Worker) Pin() string { return hash(w.public) }
func (w *Worker) reset() {
	var nonce [32]byte
	rand.Read(nonce[:])
	w.current = Record{Schema: "krino.exercise/v1", Tenant: "local", Image: w.current.Image, Revision: w.current.Revision, Examples: []string{"node", "regression", "java", "python", "python-regression", "kubernetes"}, Ticket: hash(nonce[:]), State: "idle"}
	if w.project != nil {
		w.current.Project = w.project
		if w.build != nil {
			w.current.Build = w.build
			w.current.BuildPin = w.buildPin
			w.current.Examples = append(w.current.Examples, "build")
		}
		w.current.Examples = append(w.current.Examples, "resolve")
	}
}
func (w *Worker) update(a Action, role, id string, now time.Time) bool {
	r := &w.current
	if a.Ticket != r.Ticket || !a.Allowed(role) || !hex.MatchString(id) {
		return false
	}
	switch a.Op {
	case "request":
		if r.State != "idle" || a.Example == "build" && (w.build == nil || !now.Before(w.build.Expires)) || a.Example == "resolve" && (w.project == nil || !now.Before(w.project.Expires)) {
			return false
		}
		// Rotate the approval challenge only after the exact example is fixed.
		var nonce [32]byte
		rand.Read(nonce[:])
		r.Ticket = hash(nonce[:])
		r.Example = a.Example
		if a.Example != "build" {
			r.Build = nil
			r.BuildPin = ""
		}
		if a.Example != "resolve" && a.Example != "build" {
			r.Project = nil
		}
		r.State = "pending"
		r.Until = now.Add(10 * time.Minute)
		if r.Build != nil && r.Build.Expires.Before(r.Until) {
			r.Until = r.Build.Expires
		}
		if r.Example == "resolve" && w.project.Expires.Before(r.Until) {
			r.Until = w.project.Expires
		}
	case "approve", "reject":
		if r.State != "pending" || r.Events[0].Actor == actor("analyst", id) {
			return false
		}
		if a.Op == "reject" {
			r.State = "rejected"
			break
		}
		if !now.Before(r.Until) {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		w.cancel = cancel
		r.State = "running"
		go w.execute(ctx, r.Example, r.Ticket)
	case "cancel":
		if r.State == "running" {
			r.State = "cancelling"
			w.cancel()
		} else if r.State == "pending" {
			r.State = "cancelled"
		} else {
			return false
		}
	case "clear":
		switch r.State {
		case "cancelled", "rejected", "expired", "failed", "held", "quarantined":
			w.reset()
			return true
		}
		return false
	default:
		return false
	}
	r.Events = append(r.Events, Event{a.Op, actor(role, id), now})
	return true
}
func (w *Worker) execute(ctx context.Context, example, ticket string) {
	var data []byte
	var err error
	var commit func() error
	if example == "build" {
		data, commit, err = w.candidate(ctx, ticket)
	} else {
		data, err = w.run(ctx, example)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.cancel()
	r := &w.current
	switch {
	case r.State == "cancelling":
		r.State = "cancelled"
	case err != nil || ctx.Err() != nil:
		r.State = "failed"
	case example == "build" && (!time.Now().Before(w.build.Expires) || commit() != nil):
		r.State = "failed"
	case example != "build" && !w.accepted(data, example):
		r.State = "failed"
	default:
		r.State = "held"
		if example == "regression" || example == "python-regression" {
			r.State = "quarantined"
		}
		r.Output = data
	}
	if example == "build" {
		// Clearing the record cannot re-arm a consumed approval on this worker.
		w.build = nil
		w.buildPin = ""
		w.construct = nil
	}
	r.Events = append(r.Events, Event{r.State, w.Pin(), time.Now().UTC()})
}
func (w *Worker) ServeHTTP(out http.ResponseWriter, req *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now().UTC()
	if w.current.State == "pending" && !now.Before(w.current.Until) {
		w.current.State = "expired"
		w.current.Events = append(w.current.Events, Event{"expired", w.Pin(), now})
	}
	if req.Method == "POST" {
		var a Action
		b, err := io.ReadAll(http.MaxBytesReader(out, req.Body, 1024))
		if err != nil || json.Unmarshal(b, &a, json.RejectUnknownMembers(true)) != nil || !w.update(a, req.Header.Get("X-Role"), req.Header.Get("X-Actor"), now) {
			http.Error(out, "Request refused", 409)
			return
		}
	} else if req.Method != "GET" {
		out.WriteHeader(405)
		return
	}
	data, err := json.Marshal(w.current, json.Deterministic(true))
	if err != nil {
		out.WriteHeader(500)
		return
	}
	raw, err := json.Marshal(Envelope{data, w.public, ed25519.Sign(w.key, data)})
	if err != nil {
		out.WriteHeader(500)
		return
	}
	out.Header().Set("Content-Type", "application/json")
	if _, err := out.Write(raw); err != nil {
		return
	}
}
