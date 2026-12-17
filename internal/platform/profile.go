package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/pkg/report"
)

// Profile describes imported report processing. It cannot grant registry,
// scanner, publication or assurance privileges.
type Profile struct {
	ID            string   `json:"id"`
	Scanners      []string `json:"scanners"`
	Mode          string   `json:"mode"`
	Scope         string   `json:"scope"`
	Target        string   `json:"target"`
	Digests       []string `json:"digests,omitempty"`
	CPU           int      `json:"cpu"`
	Memory        int      `json:"memory"`
	Slots         int      `json:"slots"`
	Timeout       int      `json:"timeout"`
	EngineSeconds int      `json:"engine_seconds"`
}

var profileTarget = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ /:-]{0,119}$`)
var imagePin = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (p Profile) valid() bool {
	_, err := report.SelectScanners(p.Scanners)
	if err != nil || !principal.MatchString(p.ID) || !slices.Contains([]string{"sequential", "concurrent", "adaptive"}, p.Mode) || !slices.Contains([]string{"organization", "registry", "repository", "cluster", "namespace", "application"}, p.Scope) || !profileTarget.MatchString(p.Target) || len(p.Digests) > 32 || p.CPU < 250 || p.CPU > 750 || p.Memory < 128 || p.Memory > 384 || p.Timeout < 5 || p.Timeout > 600 || p.EngineSeconds < 1 || p.EngineSeconds > p.Timeout || p.Slots < 1 || p.Slots > 4 || p.Mode == "sequential" && p.Slots != 1 {
		return false
	}
	for i, d := range p.Digests {
		if !imagePin.MatchString(d) || slices.Contains(p.Digests[:i], d) {
			return false
		}
	}
	return true
}

func (s *Store) SaveProfile(ctx context.Context, p Profile) error {
	if !p.valid() {
		return invalid
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	_, e = s.db.ExecContext(ctx, "SELECT krino.save_profile($1,$2)", p.ID, raw)
	return e
}
func (s *Store) Profiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM krino.profiles()")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Profile{}
	for rows.Next() {
		var k string
		var b []byte
		var p Profile
		if rows.Scan(&k, &b) != nil || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || !p.valid() || p.ID != k {
			return nil, corrupt
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

func (p Profile) Bind(raw []byte) (Request, error) {
	if !p.valid() {
		return Request{}, invalid
	}
	header, e := json.Marshal(p)
	if e != nil || len(header)+len(raw)+1 > 4<<20 {
		return Request{}, invalid
	}
	input := append(append(header, '\n'), raw...)
	return Request{Source: input, Format: "profiled", Feed: fmt.Sprintf("%x", sha256.Sum256(input)), Need: Budget{CPU: p.CPU, Memory: p.Memory}, Timeout: p.Timeout, Attempts: 3}, nil
}

func splitProfile(data []byte) (Profile, []byte, error) {
	header, raw, ok := bytes.Cut(data, []byte{'\n'})
	var p Profile
	if !ok || len(header) > 4096 || json.Unmarshal(header, &p, json.RejectUnknownMembers(true)) != nil || !p.valid() {
		return Profile{}, nil, corrupt
	}
	return p, raw, nil
}

func (p Profile) Accepts(result *report.Portfolio) bool {
	ids := map[string]bool{}
	for _, c := range result.Coverage {
		if p.Scope == "application" && p.Target != c.App {
			return false
		}
		if len(p.Digests) > 0 && !slices.Contains(p.Digests, c.Asset) {
			return false
		}
		ids[c.Asset] = true
	}
	return len(p.Digests) == 0 || len(ids) == len(p.Digests)
}

// Each task parses one saved report into its own slot. No evidence is cached
// across batches and no partial normalization is published.
func (p Profile) dispatch(ctx context.Context, size int64, names []string, parse func(int) error) error {
	if len(names) == 0 {
		return nil
	}
	tasks := make([]evidencebatch.Task, len(names))
	for i, name := range names {
		tasks[i] = evidencebatch.Task{
			Key:  evidencebatch.Key{Subject: "import", Engine: name, Platform: "saved", Version: "v1", Config: p.ID, Feed: "uncached"},
			Need: Budget{CPU: 125, Memory: 64}, Timeout: time.Duration(p.EngineSeconds) * time.Second,
			Produce: func(child context.Context) ([]byte, error) {
				if child.Err() != nil {
					return nil, child.Err()
				}
				if err := parse(i); err != nil {
					return nil, err
				}
				return []byte{1}, child.Err()
			},
		}
	}
	var b evidencebatch.Batch
	cap := Budget{CPU: p.CPU, Memory: p.Memory}
	if p.Mode == "adaptive" {
		return adaptiveImport(ctx, &b, cap, p.Slots, size, tasks)
	}
	_, err := b.Run(ctx, cap, p.Slots, tasks)
	return err
}

// PollProfile accepts only new, bounded-age report exports. Capture time
// orders imports but cannot establish the freshness of upstream intelligence.
func (s *Store) PollProfile(ctx context.Context, id string, interval int, data []byte) (string, error) {
	_, kind, e := s.Ready(ctx)
	if e != nil || kind != "manager" || interval < 60 || interval > 86400 {
		return "", invalid
	}
	profiles, e := s.Profiles(ctx)
	if e != nil {
		return "", e
	}
	for _, p := range profiles {
		if p.ID != id {
			continue
		}
		req, e := p.Bind(data)
		if e != nil {
			return "", e
		}
		_, result, e := normalize(req.Format, req.Source)
		if e != nil {
			return "", e
		}
		var state string
		e = s.db.QueryRowContext(ctx, "SELECT krino.poll_profile($1,$2,$3,$4,$5,$6,$7,$8)", id, interval, result.Captured, req.Source, SavedRevision(req.Feed), p.CPU, p.Memory, p.Timeout).Scan(&state)
		return state, e
	}
	return "", invalid
}
