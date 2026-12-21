package kube

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// RuntimeDelta compares container slots. Replaced replicas are separate from
// changes to the image of a slot. Missing evidence never establishes repair.
type RuntimeDelta struct {
	Recovered  int       `json:"digests_recovered,omitzero"`
	Lost       int       `json:"digests_lost,omitzero"`
	Policies   int       `json:"policy_changes,omitzero"`
	Previous   string    `json:"previous"`
	Captured   time.Time `json:"captured"`
	Added      int       `json:"added"`
	Absent     int       `json:"absent"`
	Replaced   int       `json:"replaced"`
	Images     int       `json:"images"`
	Owners     int       `json:"owners"`
	Health     int       `json:"health"`
	Incomplete bool      `json:"incomplete"`
}

// RuntimeSample retains aggregate counts only, independently of the current
// inventory. Never carry a previous digest into a newer inventory row.
type RuntimeSample struct {
	Captured   time.Time `json:"captured"`
	Inventory  string    `json:"inventory"`
	Running    int       `json:"running"`
	Unresolved int       `json:"unresolved"`
	Drift      int       `json:"drift"`
	Unknown    int       `json:"unknown"`
	Omitted    int       `json:"omitted"`
}

const historyLimit = 12

func (s ReaderSnapshot) sample(inv ExportInventory) RuntimeSample {
	x := RuntimeSample{Captured: s.Captured, Inventory: inv.SHA256, Omitted: len(s.Omitted)}
	x.Drift, x.Unknown = s.policyCounts()
	for _, row := range inv.Rows {
		if row.State == "running" {
			x.Running++
			if row.Digest == "" || row.Conflict {
				x.Unresolved++
			}
		}
	}
	return x
}

// CurrentSample applies the same checks and counting rules as the archive.
func (s ReaderSnapshot) CurrentSample() (RuntimeSample, error) {
	inv, err := s.Review()
	if err != nil {
		return RuntimeSample{}, err
	}
	return s.sample(inv), nil
}

// Review reduces an authenticated reader observation. A complete PodList
// from the relay may legitimately be empty. Uploads still require Pods.
func (s ReaderSnapshot) Review() (ExportInventory, error) {
	if !s.validPolicy() || len(s.History) > historyLimit {
		return ExportInventory{}, errReader
	}
	next := s.Captured
	for _, sample := range s.History {
		if sample.Captured.IsZero() || !sample.Captured.Before(next) || !hexPin.MatchString(sample.Inventory) ||
			sample.Running < 0 || sample.Running > 1024 || sample.Unresolved < 0 || sample.Unresolved > sample.Running ||
			sample.Drift < 0 || sample.Drift > s.Scope.PolicyCount || sample.Unknown < 0 || sample.Unknown > s.Scope.PolicyCount-sample.Drift ||
			sample.Omitted < 0 || sample.Omitted > 7 {
			return ExportInventory{}, errReader
		}
		next = sample.Captured
	}
	inv, err := reviewInventory(s.Scope.Alias, s.Inventory, true)
	if err != nil {
		return ExportInventory{}, errReader
	}
	for _, row := range inv.Rows {
		if row.Namespace != s.Scope.Namespace {
			return ExportInventory{}, errReader
		}
	}
	return inv, nil
}

func runtimeDelta(a, b *ReaderSnapshot) (*RuntimeDelta, error) {
	after, err := b.Review()
	if err != nil {
		return nil, errReader
	}
	if a == nil {
		return nil, nil
	}
	if a.Scope != b.Scope || !a.Captured.Before(b.Captured) {
		return nil, errReader
	}
	before, err := a.Review()
	if err != nil {
		return nil, errReader
	}
	type slot struct{ group, container, pod string }
	d := &RuntimeDelta{Previous: before.SHA256, Captured: a.Captured, Incomplete: len(a.Omitted)+len(b.Omitted) > 0}
	_, oldUnknown := a.policyCounts()
	_, newUnknown := b.policyCounts()
	d.Incomplete = d.Incomplete || oldUnknown+newUnknown > 0
	for i, p := range a.Policy {
		if p != b.Policy[i] {
			d.Policies++
		}
	}
	previous := a.sample(before)
	d.Incomplete = d.Incomplete || previous.Unresolved > 0
	b.History = append([]RuntimeSample{previous}, a.History[:min(len(a.History), historyLimit-1)]...)
	old := make(map[slot]RuntimeRow, len(before.Rows))
	for _, x := range before.Rows {
		old[slot{x.Group, x.Container, x.Pod}] = x
	}
	for _, x := range after.Rows {
		if x.State == "running" && x.Digest == "" {
			d.Incomplete = true
		}
		k := slot{x.Group, x.Container, x.Pod}
		prior, ok := old[k]
		if !ok {
			d.Added++
			continue
		}
		delete(old, k)
		if prior.UID != x.UID {
			d.Replaced++
		} else if prior.State == "running" && x.State == "running" {
			if prior.Digest == "" && x.Digest != "" {
				d.Recovered++
			} else if prior.Digest != "" && x.Digest == "" {
				d.Lost++
			}
		}
		if prior.Owner != x.Owner {
			d.Owners++
		}
		if prior.Repository != x.Repository || prior.Digest != x.Digest || prior.Platform != x.Platform || prior.Conflict != x.Conflict {
			d.Images++
		}
		if prior.Ready != x.Ready || prior.State != x.State {
			d.Health++
		}
	}
	d.Absent = len(old)
	return d, nil
}

type RuntimeProgress struct {
	Drift     int       `json:"drift,omitzero"`
	Unknown   int       `json:"unknown,omitzero"`
	Alias     string    `json:"alias"`
	State     string    `json:"state"`
	Attempted time.Time `json:"attempted,omitzero"`
	Saved     time.Time `json:"saved,omitzero"`
	Until     time.Time `json:"until,omitzero"`
	Next      time.Time `json:"next,omitzero"`
}

type readerCheckpoint struct {
	Retention int64           `json:"retain_seconds"`
	Scope     ReaderScope     `json:"scope"`
	Attempted time.Time       `json:"attempted"`
	State     string          `json:"state"`
	Snapshot  *ReaderSnapshot `json:"snapshot,omitzero"`
}

type runtimeHistory struct {
	mu      sync.Mutex
	dir     *os.File
	path    string
	ttl     time.Duration
	cipher  cipher.AEAD
	slots   map[string]readerCheckpoint
	started bool
	done    chan struct{}
}

func (r *RuntimeRelay) openHistory() (*runtimeHistory, error) {
	p := r.policy
	if !filepath.IsAbs(p.Archive) || filepath.Clean(p.Archive) != p.Archive || p.RetainSeconds < 300 || p.RetainSeconds > 604800 || len(r.scopes) == 0 {
		return nil, errReader
	}
	if p.Canary != nil && filepath.Clean(p.Canary.Worker.Journal) == p.Archive {
		return nil, errReader
	}
	allowed := map[string]bool{}
	for _, s := range r.scopes {
		if s.SystemUID == "" || s.NamespaceUID == "" || s.EverySeconds > p.RetainSeconds {
			return nil, errReader
		}
		allowed[s.Alias+".state"] = true
	}
	key, err := hkdf.Key(sha256.New, p.Seed, nil, "krino/runtime-archive/v1", 32)
	if err != nil {
		return nil, errReader
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errReader
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errReader
	}
	dir, err := lockRuntimeDirectory(p.Archive)
	if err != nil {
		return nil, errReader
	}
	h := &runtimeHistory{path: p.Archive, dir: dir, cipher: aead, ttl: time.Duration(p.RetainSeconds) * time.Second, slots: map[string]readerCheckpoint{}}
	ok := false
	defer func() {
		if !ok {
			_ = dir.Close()
		}
	}()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, errReader
	}
	for _, n := range names {
		if !allowed[n] {
			return nil, errReader
		}
	}
	for _, s := range r.scopes {
		if !slices.Contains(names, s.Alias+".state") {
			continue
		}
		entry, err := h.load(s)
		if err != nil {
			return nil, errReader
		}
		h.slots[s.Alias] = entry
	}
	ok = true
	return h, nil
}

func (h *runtimeHistory) load(s ReaderScope) (readerCheckpoint, error) {
	var x readerCheckpoint
	data, err := fileguard.Read(filepath.Join(h.path, s.Alias+".state"), 2<<20, true)
	if err != nil {
		return x, errReader
	}
	n := h.cipher.NonceSize()
	if len(data) < n+h.cipher.Overhead() {
		return x, errReader
	}
	plain, err := h.cipher.Open(nil, data[:n], data[n:], []byte(s.Alias))
	if err != nil || json.Unmarshal(plain, &x, json.RejectUnknownMembers(true)) != nil || x.Scope != s || x.Retention != int64(h.ttl/time.Second) ||
		x.Attempted.IsZero() || x.Attempted.After(time.Now()) || !slices.Contains([]string{"saved", "collection", "expired"}, x.State) ||
		(x.State == "saved" && x.Snapshot == nil) || (x.State == "expired" && x.Snapshot != nil) {
		return readerCheckpoint{}, errReader
	}
	if a := x.Snapshot; a != nil {
		if a.Scope != s || a.Captured.IsZero() || a.Captured.After(x.Attempted) {
			return readerCheckpoint{}, errReader
		}
		if _, err := runtimeDelta(nil, a); err != nil {
			return readerCheckpoint{}, errReader
		}
	}
	return x, nil
}

func (h *runtimeHistory) save(x readerCheckpoint) error {
	if h.dir == nil {
		return errReader
	}
	raw, err := json.Marshal(x, json.Deterministic(true))
	if err != nil {
		return errReader
	}
	path := filepath.Join(h.path, x.Scope.Alias+".state")
	nonce := make([]byte, h.cipher.NonceSize())
	rand.Read(nonce)
	box := append(nonce, h.cipher.Seal(nil, nonce, raw, []byte(x.Scope.Alias))...)
	info, e := os.Lstat(h.path)
	held, f := h.dir.Stat()
	if e != nil || f != nil || !os.SameFile(held, info) || info.Mode().Perm() != 0700 || len(box) > 2<<20 ||
		fileguard.Store(path, box) != nil || h.dir.Sync() != nil {
		return errReader
	}
	h.slots[x.Scope.Alias] = x
	return nil
}

func (h *runtimeHistory) close() {
	h.mu.Lock()
	done := h.done
	h.mu.Unlock()
	if done != nil {
		<-done
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dir != nil {
		_ = h.dir.Close()
		h.dir = nil
	}
}

func (h *runtimeHistory) expire(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, x := range h.slots {
		if x.Snapshot == nil {
			continue
		}
		cutoff := now.Add(-h.ttl)
		if !x.Snapshot.Captured.After(cutoff) {
			x.Snapshot = nil
			if x.State == "saved" {
				x.State = "expired"
			}
		} else {
			// Signed replies may still be serializing the old snapshot.
			s := *x.Snapshot
			for len(s.History) > 0 && !s.History[len(s.History)-1].Captured.After(cutoff) {
				s.History = s.History[:len(s.History)-1]
			}
			if s.Delta != nil && !s.Delta.Captured.After(cutoff) {
				s.Delta = nil
			}
			if s.Delta == x.Snapshot.Delta && len(s.History) == len(x.Snapshot.History) {
				continue
			}
			x.Snapshot = &s
		}
		if h.save(x) != nil {
			x.State = "storage"
			h.slots[name] = x
		}
	}
}

func (h *runtimeHistory) snapshot(s ReaderScope) (*ReaderSnapshot, time.Time) {
	now := time.Now().UTC()
	h.expire(now)
	h.mu.Lock()
	defer h.mu.Unlock()
	x := h.slots[s.Alias]
	if x.Snapshot == nil || x.Scope != s || x.State != "saved" || x.Snapshot.Captured.After(now) {
		return nil, time.Time{}
	}
	return x.Snapshot, x.Snapshot.Captured.Add(h.ttl)
}

func (h *runtimeHistory) summary(scopes []ReaderScope) []RuntimeProgress {
	h.expire(time.Now().UTC())
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []RuntimeProgress
	for _, s := range scopes {
		e, found := h.slots[s.Alias]
		progress := RuntimeProgress{Alias: s.Alias, State: "waiting"}
		if found {
			progress.State = e.State
			progress.Attempted = e.Attempted
			if e.State == "saved" && e.Snapshot != nil {
				progress.Drift, progress.Unknown = e.Snapshot.policyCounts()
				progress.Saved = e.Snapshot.Captured
				progress.Until = e.Snapshot.Captured.Add(h.ttl)
			}
			if s.EverySeconds > 0 {
				progress.Next = e.Attempted.Add(time.Duration(s.EverySeconds) * time.Second)
			}
		}
		out = append(out, progress)
	}
	return out
}

func (r *RuntimeRelay) capture(ctx context.Context, i int) (*ReaderSnapshot, string) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	x, err := r.policy.Readers[i].collect(ctx)
	if h := r.history; h != nil {
		now := time.Now().UTC()
		h.expire(now)
		h.mu.Lock()
		defer h.mu.Unlock()
		scope := r.scopes[i]
		prior := h.slots[scope.Alias]
		next := readerCheckpoint{Retention: int64(h.ttl / time.Second), Scope: scope, Attempted: now, State: "collection", Snapshot: prior.Snapshot}
		if err == nil && x.Scope == scope {
			x.Delta, err = runtimeDelta(prior.Snapshot, &x)
			if x.Delta != nil && prior.State != "saved" {
				x.Delta.Incomplete = true
			}
			if err == nil {
				next.State = "saved"
				next.Snapshot = &x
			}
		} else {
			err = errReader
		}
		if h.save(next) != nil {
			next.State = "storage"
			next.Snapshot = nil
			h.slots[scope.Alias] = next
			return nil, "storage"
		}
	}
	if err != nil {
		return nil, "collection"
	}
	return &x, ""
}

// StartReconciliation is deliberately separate from policy inspection.
// There is no remote scheduling endpoint and all reads share the same semaphore.
func (r *RuntimeRelay) StartReconciliation() {
	h := r.history
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.started || h.dir == nil || r.ctx.Err() != nil {
		return
	}
	h.started = true
	h.done = make(chan struct{})
	go func() {
		defer close(h.done)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			r.reconcile()
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (r *RuntimeRelay) reconcile() {
	status := r.history.summary(r.scopes)
	for i, s := range r.scopes {
		if r.ctx.Err() != nil {
			return
		}
		if s.EverySeconds == 0 || status[i].Next.After(time.Now()) {
			continue
		}
		select {
		case r.active <- struct{}{}:
			_, _ = r.capture(r.ctx, i)
			<-r.active
		default:
			return
		}
	}
}
