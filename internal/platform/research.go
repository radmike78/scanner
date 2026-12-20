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
	stamps := r.PublisherStamps()
	raw, err := json.Marshal(stamps)
	if err != nil {
		return false
	}
	err = s.db.QueryRowContext(ctx, "SELECT krino.research_accept($1,$2,$3,$4,$5)", r.Digest, r.Signer, r.Retrieved, r.Expires, string(raw)).Scan(&ok)
	return err == nil && ok
}
