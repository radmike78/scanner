package reeval

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

// Record is one inventory held for re-matching, with the answers it produced
// and the exact data those answers came from.
//
// Holding the findings alongside the inventory is what makes a change report
// possible at all. Without them the next pass can say what is true now but not
// what changed, and "here are 340 findings again" is not information.
type Record struct {
	// Asset is the stored inventory. It is never re-collected by this package;
	// a new push produces a new scan, which replaces the record.
	Asset asset.Asset `json:"asset"`
	// Findings are the results of the last match, after threat enrichment, so
	// a KEV addition is visible as a change rather than invisible.
	Findings []finding.Finding `json:"findings,omitempty"`
	// Feeds is the data those findings came from. This is the "before" side of
	// every comparison.
	Feeds     []feed.State `json:"feeds,omitempty"`
	MatchedAt time.Time    `json:"matched_at"`
	// StoredAt is when the inventory was collected, which is a different fact
	// from when it was last matched — and the gap between them is exactly the
	// window this package is here to close.
	StoredAt time.Time `json:"stored_at"`
}

// Store holds inventories between passes.
type Store interface {
	List() ([]*Record, error)
	Put(*Record) error
}

// FileStore is a directory of records, one JSON file per asset. A directory is
// deliberate: it is inspectable, it diffs, it backs up, and it is one fewer
// service to run for a feature whose entire value is being cheap enough to run
// often.
type FileStore struct{ Dir string }

const maxRecordSize = 64 << 20

func checkStore(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return errors.New("inventory directory must be a real directory without shared writers")
	}
	return nil
}

// NewFileStore creates the directory if it is missing.
func NewFileStore(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("a store directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkStore(dir); err != nil {
		return nil, err
	}
	return &FileStore{Dir: dir}, nil
}

// Put writes a record, replacing any previous inventory for the same asset.
func (s *FileStore) Put(r *Record) error {
	if r == nil || r.Asset.ID == "" {
		return fmt.Errorf("a record needs an asset with an ID")
	}
	if r.StoredAt.IsZero() {
		r.StoredAt = r.Asset.CollectedAt
	}
	if err := checkStore(s.Dir); err != nil {
		return err
	}
	path := filepath.Join(s.Dir, filename(r.Asset.ID))

	// Written and renamed, so an interrupted write never leaves a record that
	// parses as an asset with no findings — which would read as "everything
	// was fixed" on the next pass.
	tmp, err := os.CreateTemp(s.Dir, ".record-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return errors.Join(err, tmp.Close())
	}
	info, err := tmp.Stat()
	if err != nil || info.Size() > maxRecordSize {
		return errors.Join(errors.New("invalid or oversized inventory"), err, tmp.Close())
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// List reads every record, newest inventory first.
//
// A record that will not parse is an error, not a skip. Silently ignoring it
// would drop an asset out of every future pass without anyone noticing, and an
// asset that has quietly stopped being evaluated is the worst failure this
// package can have.
func (s *FileStore) List() ([]*Record, error) {
	if err := checkStore(s.Dir); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Record
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path, err := filepath.Abs(filepath.Join(s.Dir, e.Name()))
		if err != nil {
			return nil, err
		}
		raw, err := privatefile.Read(path, maxRecordSize)
		if err != nil {
			return nil, fmt.Errorf("%s: %w — an unreadable record means an asset silently stops being evaluated", path, err)
		}
		var r Record
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("%s: %w — an unreadable record means an asset silently stops being evaluated, so this is fatal rather than skipped", path, err)
		}
		if r.Asset.ID == "" {
			return nil, fmt.Errorf("%s: record has no asset ID", path)
		}
		if e.Name() != filename(r.Asset.ID) {
			return nil, errors.New("record filename does not match asset ID")
		}
		out = append(out, &r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StoredAt.Equal(out[j].StoredAt) {
			return out[i].StoredAt.After(out[j].StoredAt)
		}
		return out[i].Asset.ID < out[j].Asset.ID
	})
	return out, nil
}

// filename keeps the asset ID legible in a directory listing while staying a
// valid filename. Asset IDs carry colons and slashes; the hash suffix is what
// keeps two assets that sanitize to the same string apart.
func filename(id string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
			return r
		}
		return '-'
	}, id)
	if len(safe) > 80 {
		safe = safe[:80]
	}
	sum := sha256.Sum256([]byte(id))
	return fmt.Sprintf("%s-%x.json", strings.Trim(safe, "-"), sum[:6])
}

// MemStore is an in-memory store, for tests and for a single-shot pass that
// has no reason to persist anything.
type MemStore struct{ Records map[string]*Record }

func NewMemStore() *MemStore { return &MemStore{Records: map[string]*Record{}} }

func (s *MemStore) Put(r *Record) error {
	if r == nil || r.Asset.ID == "" {
		return fmt.Errorf("a record needs an asset with an ID")
	}
	s.Records[r.Asset.ID] = r
	return nil
}

func (s *MemStore) List() ([]*Record, error) {
	out := make([]*Record, 0, len(s.Records))
	for _, r := range s.Records {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Asset.ID < out[j].Asset.ID })
	return out, nil
}

// Save writes back the records a pass updated.
func Save(s Store, records []*Record) error {
	for _, r := range records {
		if err := s.Put(r); err != nil {
			return err
		}
	}
	return nil
}

// Latest is the feed state across all records: the "before" side of the next
// comparison. Where records disagree — one scanned yesterday, one an hour ago —
// the oldest snapshot wins, because a scope only counts as unchanged if it is
// unchanged for everything being compared against it.
func Latest(records []*Record) []feed.State {
	oldest := map[string]feed.State{}
	for _, r := range records {
		for _, s := range r.Feeds {
			cur, seen := oldest[key(s)]
			if !seen || s.LastSuccess.Before(cur.LastSuccess) {
				oldest[key(s)] = s
			}
		}
	}
	out := make([]feed.State, 0, len(oldest))
	for _, s := range oldest {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out
}
