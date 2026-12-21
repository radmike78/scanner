package kube

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// Only an operator can install a staged pair. No browser can submit a
// manifest or a destination to the relay, even with analyst permissions.
type ApprovedCanary struct {
	Worker  RolloutConfig  `json:"worker"`
	Request RolloutRequest `json:"request"`
}

type RelayPolicy struct {
	Ownership     []GitOwnership  `json:"ownership,omitzero"`
	Archive       string          `json:"archive,omitzero"`
	RetainSeconds int             `json:"retain_seconds,omitzero"`
	Seed          []byte          `json:"seed"`
	Readers       []RuntimeReader `json:"readers"`
	Canary        *ApprovedCanary `json:"canary,omitzero"`
}

type CanaryStatus struct {
	State    string `json:"state"`
	Proposal string `json:"proposal"`
	Decision string `json:"decision"`
	Expires  int64  `json:"expires"`
	Recorder []byte `json:"recorder"`
	Receipt  []byte `json:"receipt,omitzero"`
	Stored   bool   `json:"stored"`
}

type RuntimeRelay struct {
	history *runtimeHistory

	key    ed25519.PrivateKey
	scopes []ReaderScope
	policy RelayPolicy
	active chan struct{}
	trial  CanaryStatus
	ctx    context.Context
	cancel context.CancelFunc
	abort  context.CancelFunc
	lock   sync.Mutex
	done   chan struct{}
}

func NewRuntimeRelay(p RelayPolicy) (*RuntimeRelay, error) {
	if len(p.Seed) != 32 || len(p.Readers) > 8 || len(p.Ownership) > 128 || len(p.Readers) == 0 && p.Canary == nil && len(p.Ownership) == 0 {
		return nil, errReader
	}
	r := &RuntimeRelay{key: ed25519.NewKeyFromSeed(p.Seed), policy: p, active: make(chan struct{}, 1)}
	claims := map[string]bool{}
	for _, a := range p.Ownership {
		if !a.valid() || claims[a.fingerprint()] {
			return nil, errReader
		}
		claims[a.fingerprint()] = true
	}
	seen := map[string]bool{}
	for _, profile := range p.Readers {
		_, scope, err := profile.client()
		if err != nil || seen[scope.Alias] {
			return nil, errReader
		}
		r.scopes = append(r.scopes, scope)
		seen[scope.Alias] = true
	}
	if slot := p.Canary; slot != nil {
		a, q := slot.Worker.Authority, slot.Request
		stage, restore, err := RolloutMessages(a, q)
		if err != nil || a.Tenant != "local" || !ed25519.Verify(a.StageKey, stage, q.Stage) || !ed25519.Verify(a.RecoveryKey, restore, q.Recovery) ||
			bytes.Equal(a.StageKey, r.key[32:]) || bytes.Equal(a.RecoveryKey, r.key[32:]) || bytes.Equal(a.RecorderKey, r.key[32:]) || len(slot.Worker.RecorderSeed) != 32 || !bytes.Equal(ed25519.NewKeyFromSeed(slot.Worker.RecorderSeed)[32:], a.RecorderKey) {
			return nil, errReader
		}
		id := checksum(append(append(stage, q.Stage...), q.Recovery...))
		r.trial = CanaryStatus{State: "approved", Proposal: q.Review.ProposalSHA256, Decision: id, Expires: q.Expires, Recorder: a.RecorderKey}
		trial, err := newRolloutClient(slot.Worker, q)
		if err != nil {
			return nil, errReader
		}
		trial.http.CloseIdleConnections()
		dir, err := os.Lstat(slot.Worker.Journal)
		if err != nil || !filepath.IsAbs(slot.Worker.Journal) || !dir.IsDir() || dir.Mode().Perm() != 0700 {
			return nil, errReader
		}
		if _, err := os.Lstat(filepath.Join(slot.Worker.Journal, id)); !os.IsNotExist(err) {
			// A consumed authorization can never become actionable after restart.
			r.trial.State = "unconfirmed"
			raw, readErr := fileguard.Read(filepath.Join(slot.Worker.Journal, id+".json"), 8192, true)
			signed, verifyErr := VerifyRollout(raw, a.RecorderKey)
			if readErr == nil && verifyErr == nil && signed.DecisionSHA256 == id && signed.ProposalSHA256 == r.trial.Proposal {
				r.trial.State, r.trial.Stored, r.trial.Receipt = signed.State, true, raw
			}
		}
	}
	if p.Archive != "" {
		h, err := r.openHistory()
		if err != nil {
			return nil, errReader
		}
		r.history = h
	} else {
		if p.RetainSeconds != 0 {
			return nil, errReader
		}
		for _, s := range r.scopes {
			if s.EverySeconds != 0 {
				return nil, errReader
			}
		}
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r, nil
}

func (r *RuntimeRelay) Pin() string { return checksum(r.key[32:]) }

func (r *RuntimeRelay) Close() {
	r.lock.Lock()
	r.cancel()
	wait := r.done
	r.lock.Unlock()
	if r.history != nil {
		r.history.close()
	}
	if wait != nil {
		<-wait
	}
}

func (r *RuntimeRelay) canary(q ReaderQuery) (CanaryStatus, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.policy.Canary == nil || q.Alias != r.trial.Proposal || q.Action != "trial" && r.ctx.Err() != nil {
		return CanaryStatus{}, errReader
	}
	switch q.Action {
	case "trial":
		if q.Identity != "" && q.Identity != r.trial.Decision {
			return CanaryStatus{}, errReader
		}
	case "dispatch":
		if q.Identity != r.trial.Decision || r.trial.State != "approved" || r.trial.Expires < time.Now().Unix()+180 || r.trial.Expires > time.Now().Unix()+900 {
			return CanaryStatus{}, errReader
		}
		r.trial.State = "running"
		r.done = make(chan struct{})
		ctx, abort := context.WithCancel(r.ctx)
		r.abort = abort
		go r.run(ctx)
	case "abort":
		if q.Identity != r.trial.Decision || r.trial.State != "running" {
			return CanaryStatus{}, errReader
		}
		r.trial.State = "stopping"
		r.abort()
	default:
		return CanaryStatus{}, errReader
	}
	return r.trial, nil
}

func (r *RuntimeRelay) run(ctx context.Context) {
	defer r.abort()
	defer close(r.done)
	slot := r.policy.Canary
	raw, _ := RunRollout(ctx, slot.Worker, slot.Request)
	result, err := VerifyRollout(raw, slot.Worker.Authority.RecorderKey)
	r.lock.Lock()
	defer r.lock.Unlock()
	r.trial.State = "unconfirmed"
	if err == nil && result.DecisionSHA256 == r.trial.Decision && result.ProposalSHA256 == r.trial.Proposal {
		r.trial.State = result.State
		r.trial.Receipt = raw
		r.trial.Stored = fileguard.Store(filepath.Join(slot.Worker.Journal, result.DecisionSHA256+".json"), raw) == nil
	}
}

func (r *RuntimeRelay) answer(ctx context.Context, q ReaderQuery) ReaderReply {
	result := ReaderReply{Query: q}
	switch q.Action {
	case "catalog":
		if q.Alias != "" || q.Identity != "" {
			break
		}
		result.Scopes = r.scopes
		if r.history != nil {
			result.Schedule = r.history.summary(r.scopes)
		}
		return result
	case "ownership":
		for _, claim := range r.policy.Ownership {
			if claim.matches(q) {
				result.Ownership = &claim
				return result
			}
		}
	case "refresh", "saved":
		for i, s := range r.scopes {
			if q.Alias != s.Alias || q.Identity != s.Identity {
				continue
			}
			if q.Action == "saved" {
				if r.history != nil {
					result.Snapshot, result.Until = r.history.snapshot(s)
					if result.Snapshot != nil {
						return result
					}
				}
				result.Failure = "missing"
				return result
			}
			select {
			case r.active <- struct{}{}:
				defer func() { <-r.active }()
			default:
				result.Failure = "busy"
				return result
			}
			result.Snapshot, result.Failure = r.capture(ctx, i)
			return result
		}
	case "trial", "dispatch", "abort":
		state, err := r.canary(q)
		if err == nil {
			result.Trial = &state
			return result
		}
	}
	result.Failure = "scope"
	return result
}

func (r *RuntimeRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Header.Get("X-Krino-Reader") != r.Pin() || req.Method != "POST" || req.URL.RequestURI() != "/v1/runtime" || req.Host != "local" {
		http.Error(w, "invalid relay request", 400)
		return
	}
	var q ReaderQuery
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 2048))
	if err != nil || json.Unmarshal(body, &q, json.RejectUnknownMembers(true)) != nil || !hexPin.MatchString(q.Nonce) {
		http.Error(w, "invalid query", 400)
		return
	}
	record, err := r.answer(req.Context(), q).sign(r.key)
	if err != nil {
		http.Error(w, "unable to sign observation", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if json.MarshalWrite(w, record) != nil {
		return
	}
}

// RequestRuntime checks the signature and challenge even though the Unix
// channel is private. The processor has no network access to the cluster.
func RequestRuntime(ctx context.Context, socket, pin string, q ReaderQuery) (ReaderReply, ReaderRecord, error) {
	var empty ReaderReply
	var record ReaderRecord
	if !hexPin.MatchString(pin) {
		return empty, record, errReader
	}
	data, err := json.Marshal(q)
	if err != nil {
		return empty, record, errReader
	}
	client := http.Client{Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://local/v1/runtime", bytes.NewReader(data))
	if err != nil {
		return empty, record, errReader
	}
	req.Header.Set("X-Krino-Reader", pin)
	resp, err := client.Do(req)
	if err != nil {
		return empty, record, errReader
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(b) > 2<<20 || resp.StatusCode != 200 || json.Unmarshal(b, &record, json.RejectUnknownMembers(true)) != nil {
		return empty, record, errReader
	}
	reply, err := record.Verify(q, pin)
	return reply, record, err
}
