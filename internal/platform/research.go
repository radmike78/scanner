package platform

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"maps"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

var researchDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// One immutable public index per processor. Paths and trust anchors are
// administrator-owned. No request can select a key, origin, revision or file.
type ResearchCache struct {
	changes  []ResearchTransition
	mu       sync.Mutex
	index    *report.Research
	key, sig []byte
	floor    map[string]report.SignalRevision
}

func (c *ResearchCache) Load(ctx context.Context, db *Store, dir string, now time.Time, write bool) (*report.Research, string) {
	notice := "No approved public research loaded. Review imported and signed evidence."
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, notice
	}
	defer root.Close()
	read := PeerReader(root)
	c.mu.Lock()
	defer c.mu.Unlock()
	pin, err := read("research.current", 65)
	if os.IsNotExist(err) {
		return nil, notice
	}
	notice = "Public research unavailable, outdated or inconsistent. Refresh the approved revision."
	if err != nil || len(pin) != 65 || pin[64] != '\n' {
		return nil, notice
	}
	digest := string(pin[:64])
	if !researchDigest.MatchString(digest) {
		return nil, notice
	}
	key, err := read("research.pem", 4096)
	if err != nil {
		return nil, notice
	}
	sig, err := read(digest+".sig", 64)
	if err != nil {
		return nil, notice
	}
	next := c.index
	if c.index == nil || c.index.Digest != digest || !bytes.Equal(key, c.key) || !bytes.Equal(sig, c.sig) {
		doc, err := read(digest+".json", 16<<20)
		if err != nil {
			return nil, notice
		}
		candidate, err := report.VerifyResearch(bytes.NewReader(doc), bytes.NewReader(sig), bytes.NewReader(key), digest, now)
		if err != nil {
			return nil, notice
		}
		if old := c.index; db == nil && old != nil && old.Digest != digest {
			if !report.AdvancesResearch(old, candidate, c.floor) {
				return nil, notice
			}
			for id, r := range candidate.Records {
				if prev, ok := old.Records[id]; ok && (r.Updated.Before(prev.Updated) || r.Modified.Before(prev.Modified)) {
					return nil, notice
				}
			}
		}
		next = candidate
	}
	if now.Before(next.Retrieved) || !now.Before(next.Expires) || (db == nil && write) || db != nil && !db.acceptResearch(ctx, next, write) {
		return nil, notice
	}
	// For processors without a database, retain the same source high-water
	// marks for the process lifetime, including temporarily omitted sources.
	if db == nil && next != c.index {
		stamps := next.PublisherStamps()
		total := len(c.floor)
		for name := range stamps {
			if _, ok := c.floor[name]; !ok {
				total++
			}
		}
		if total > 100000 {
			return nil, notice
		}
		if c.floor == nil {
			c.floor = map[string]report.SignalRevision{}
		}
		maps.Copy(c.floor, stamps)
	}
	if c.index != nil && c.index.Digest != next.Digest {
		delta, err := report.ResearchChanges(c.index, next, now)
		if err != nil {
			c.changes = nil
		} else {
			c.changes = append(c.changes, ResearchTransition{Previous: delta.Previous, Current: delta.Next, Retrieved: next.Retrieved, Updated: len(delta.Updated), Omitted: len(delta.Omitted), Reassess: delta.Reassess, KEV: next.KEV, EPSS: next.EPSS})
			if len(c.changes) > 12 {
				c.changes = c.changes[1:]
			}
		}
	}
	c.index, c.key, c.sig = next, key, sig
	return next, ""
}

// PeerReader bounds regular files under the read-only administrator volume.
func PeerReader(root *os.Root) func(string, int64) ([]byte, error) {
	return func(name string, limit int64) ([]byte, error) {
		f, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
			return nil, os.ErrInvalid
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(b)) != info.Size() {
			return nil, os.ErrInvalid
		}
		return b, nil
	}
}

// Check the persistent head even on cache hits and repeat the comparison
// inside research_accept under the tenant's transaction lock.
func (s *Store) acceptResearch(ctx context.Context, r *report.Research, write bool) bool {
	var ok bool
	err := s.db.QueryRowContext(ctx, "SELECT krino.research_current($1,$2)", r.Digest, r.Signer).Scan(&ok)
	if err != nil || ok || !write {
		return err == nil && ok
	}
	raw, err := researchStamps(r)
	if err != nil {
		return false
	}
	err = s.db.QueryRowContext(ctx, "SELECT krino.research_accept($1,$2,$3,$4,$5)", r.Digest, r.Signer, r.Retrieved, r.Expires, string(raw)).Scan(&ok)
	return err == nil && ok
}

// ResearchTransition contains public metadata only. The database, not this
// bounded process view, owns the persistent publisher anti-rollback floors.
type ResearchTransition struct {
	Previous  string                 `json:"previous"`
	Current   string                 `json:"current"`
	Retrieved time.Time              `json:"retrieved"`
	Updated   int                    `json:"updated"`
	Omitted   int                    `json:"omitted"`
	Reassess  []string               `json:"reassess"`
	KEV       *report.SignalRevision `json:"kev"`
	EPSS      *report.SignalRevision `json:"epss"`
}

func (c *ResearchCache) Transitions(active string) []ResearchTransition {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.index == nil || c.index.Digest != active {
		return nil
	}
	return append([]ResearchTransition(nil), c.changes...)
}

// AcceptedRevision identifies an accepted public release. It does not authorize
// a prior revision for reuse, even if it has not reached its expiry date.
type AcceptedRevision struct {
	Points    map[string]*ResearchPoint `json:"points"`
	Digest    string                    `json:"sha256"`
	Signer    string                    `json:"signer_sha256"`
	Retrieved time.Time                 `json:"retrieved"`
	Expires   time.Time                 `json:"expires"`
	Accepted  time.Time                 `json:"accepted"`
	KEV       *report.SignalRevision    `json:"kev"`
	EPSS      *report.SignalRevision    `json:"epss"`
}

// AcceptedRevisions returns a bounded, newest-first ledger view. Refuse to
// combine a stale index with a newer release accepted by a different process.
func (s *Store) AcceptedRevisions(ctx context.Context, active string) ([]AcceptedRevision, error) {
	if s == nil || !researchDigest.MatchString(active) {
		return nil, invalid
	}
	rows, err := s.db.QueryContext(ctx, "SELECT pin,signer_hash,fetched,deadline,recorded,kev,epss FROM krino.research_revisions()")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var revisions []AcceptedRevision
	for rows.Next() {
		var item AcceptedRevision
		var kev, epss []byte
		if err := rows.Scan(&item.Digest, &item.Signer, &item.Retrieved, &item.Expires, &item.Accepted, &kev, &epss); err != nil {
			return nil, err
		}
		n := len(revisions)
		if n >= 12 || n == 0 && item.Digest != active || n > 0 && !item.Retrieved.Before(revisions[n-1].Retrieved) || !researchDigest.MatchString(item.Digest) || !researchDigest.MatchString(item.Signer) {
			return nil, invalid
		}
		for i, b := range [][]byte{kev, epss} {
			if b == nil {
				continue
			}
			var signal report.SignalRevision
			if len(b) > 512 || json.Unmarshal(b, &signal) != nil || !researchDigest.MatchString(signal.Digest) || signal.Published.IsZero() {
				return nil, invalid
			}
			if i == 0 {
				item.KEV = &signal
			} else {
				item.EPSS = &signal
			}
		}
		revisions = append(revisions, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(revisions) == 0 {
		return nil, invalid
	}
	if err := s.readResearchPoints(ctx, revisions); err != nil {
		return nil, err
	}
	return revisions, nil
}
