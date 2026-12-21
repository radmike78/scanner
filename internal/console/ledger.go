package console

import (
	"context"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/radmike78/scanner/pkg/report"

	"github.com/radmike78/scanner/internal/fileguard"
)

func subject(f report.Instance) string { return report.ReviewSubject(f) }

type Event struct {
	fields
	DelegatedBy string    `json:"delegated_by,omitempty"`
	Key         string    `json:"key,omitempty"`
	Subject     string    `json:"subject"`
	Index       int       `json:"index"`
	Action      string    `json:"action"`
	Reason      string    `json:"reason"`
	Actor       string    `json:"actor"`
	At          time.Time `json:"at"`
}

type decision struct {
	fields
	Subject  string `json:"subject"`
	Index    *int   `json:"index"`
	Revision *int   `json:"revision"`
	Action   string `json:"action"`
	Reason   string `json:"reason"`
	Digest   string `json:"digest"`
}

type ledger struct {
	Schema string  `json:"schema"`
	Tenant string  `json:"tenant"`
	Digest string  `json:"digest"`
	Events []Event `json:"events"`
}

const maxEvents = 4096

type workspace struct {
	access      *accessReview
	exceptions  report.ExceptionPolicy
	current     CurrentSource
	backend     ReviewBackend
	counts      counters
	id, path    string
	portfolio   *report.Portfolio
	sources     map[string][]byte
	mu          sync.Mutex
	events      []Event
	last        map[int]Event
	blocked     bool
	assignments map[int]Event
	analysts    []string
	originals   map[string]bool
}

var errAuthorization = errors.New("authorization no longer valid")
var errTransition = errors.New("invalid decision")
var errStore = errors.New("review store unavailable")

func (ws *workspace) allowed(e Event, role string) bool {
	if e.Index < 0 || e.Index >= len(ws.portfolio.Findings) || len(ws.events) >= maxEvents || !idPattern.MatchString(e.Actor) || e.At.IsZero() || len(e.Reason) > 256 || e.Reason == "" || strings.TrimSpace(e.Reason) != e.Reason || strings.IndexFunc(e.Reason, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return false
	}
	f := ws.portfolio.Findings[e.Index]
	if f.Intelligence.Incident || e.Subject != subject(f) || !keyPattern.MatchString(e.Key) || f.Proposal == "" || f.Conflict || f.Decision != nil {
		return false
	}
	return ws.transition(e, role)
}

func (ws *workspace) initProjection() {
	ws.last = make(map[int]Event)
	ws.assignments = make(map[int]Event)
	ws.originals = map[string]bool{}
	for _, r := range ws.portfolio.Coverage {
		ws.originals[r.SourceHash] = true
	}
}
func (ws *workspace) restore() error {
	ws.initProjection()
	raw, err := privateFile(ws.path, 8<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errStore
	}
	return ws.replay(raw)
}
func (ws *workspace) replay(raw []byte) error {
	var doc ledger
	if json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)) != nil || doc.Schema != "krino.review-log/v1" || doc.Digest != ws.portfolio.Digest || doc.Tenant != ws.id || len(doc.Events) == 0 {
		return errStore
	}
	for _, e := range doc.Events {
		if !ws.allowed(e, roleFor(e)) {
			return errStore
		}
		ws.events = append(ws.events, e)
		ws.record(e)
	}
	return nil
}

func (ws *workspace) history() ([]Event, bool) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	events := append([]Event(nil), ws.events...)
	for i := range events {
		events[i].Key = ""
	}
	return events, !ws.blocked
}

// Single writer per state directory. Commit to a private temporary file,
// fsync, rename, and fail closed on an uncertain directory sync.
func (ws *workspace) commit(parent context.Context, m member, d decision, authorized func() bool) (Event, error) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if parent.Err() != nil || !authorized() {
		return Event{}, errAuthorization
	}
	if ws.blocked {
		return Event{}, errStore
	}
	if d.Index == nil || d.Revision == nil || *d.Revision != len(ws.events) || d.Digest != ws.portfolio.Digest {
		return Event{}, errTransition
	}
	if d.Action == "assign" && !slices.Contains(ws.analysts, d.Owner) {
		return Event{}, errTransition
	}
	e := Event{fields: d.fields, Key: m.Key, Subject: d.Subject, Index: *d.Index, Action: d.Action, Reason: d.Reason, Actor: m.ID, At: time.Now().UTC()}
	role := m.Role
	if role == "delegate" {
		if !m.Delegation.permits(ws, e) {
			return Event{}, errAuthorization
		}
		e.DelegatedBy = m.Delegation.Sponsor
		role = "approver"
	}
	if !ws.allowed(e, role) {
		return Event{}, errTransition
	}
	// Apply today's policy to new writes only. Never invalidate the
	// historical decision ledger when an administrator tightens a rule.
	if e.Action == "grant" || e.Action == "exception" {
		at := e.At
		if e.Action == "grant" {
			at = ws.last[e.Index].At
		}
		f := ws.portfolio.Findings[e.Index]
		if !report.InExceptionWindow(ws.exceptions.Days(f.Identity, f.Risk.Level), at, e.Until) {
			return Event{}, errTransition
		}
	}
	next := append(ws.events, e)
	data, err := json.Marshal(ledger{"krino.review-log/v1", ws.id, d.Digest, next})
	if err != nil || len(data) > 8<<20 {
		return Event{}, errStore
	}
	if ws.backend != nil {
		raw, err := json.Marshal(e)
		if err != nil {
			return Event{}, errStore
		}
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		if !authorized() {
			return Event{}, errAuthorization
		}
		ok, err := ws.backend.Append(ctx, len(ws.events), raw)
		if err != nil {
			return Event{}, errStore
		}
		if !ok {
			return Event{}, errTransition
		}
	} else if err := ws.saveFile(data, authorized); err != nil {
		return Event{}, err
	}
	ws.events = next
	ws.record(e)
	e.Key = ""
	return e, nil
}

func (ws *workspace) saveFile(data []byte, authorized func() bool) error {
	dir := filepath.Dir(ws.path)
	tmp, err := os.CreateTemp(dir, ".review-*")
	if err != nil {
		return errStore
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if !authorized() {
		return errAuthorization
	}
	if err != nil || os.Rename(tmp.Name(), ws.path) != nil {
		return errStore
	}
	fd, err := fileguard.Directory(dir)
	if err == nil {
		err = errors.Join(fd.Sync(), fd.Close())
	}
	if err != nil {
		ws.blocked = true
		return errStore
	}
	return nil
}
