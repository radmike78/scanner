package platform

import (
	"context"
	"encoding/json/v2"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
)

type ScanPlan struct {
	Request   ScanRequest       `json:"request"`
	Seconds   int               `json:"seconds"`
	Count     int               `json:"count"`
	Successor *imageaudit.Image `json:"successor,omitempty"`
}

type ScanRule struct {
	ID        string    `json:"id"`
	Plan      ScanPlan  `json:"plan"`
	Due       time.Time `json:"due"`
	Deadline  time.Time `json:"deadline"`
	Remaining int       `json:"remaining"`
	State     string    `json:"state"`
	LastScan  string    `json:"last_scan,omitempty"`
}

func (p ScanPlan) Valid() bool {
	r := p.Request
	if !r.Selection.Valid() || !r.AuthorizedSource() || len(r.Links) > 1 || p.Count < 1 || p.Count > 8 {
		return false
	}
	img := r.Selection.Image
	if len(r.Links) == 1 {
		l := r.Links[0]
		if !principal.MatchString(l.Registry) || l.Authority == "" || l.Repository == "" || l.Capture == "" || l.Image.Tag == "" || l.Image.Platform != img.Platform || l.Image.Digest != img.Digest {
			return false
		}
	}
	if p.Successor == nil {
		return p.Seconds == 300 || p.Seconds == 900 || p.Seconds == 3600
	}
	next := *p.Successor
	if len(r.Links) != 1 || p.Count != 1 || p.Seconds != 0 || !next.Valid() || next.Digest == img.Digest || next.Platform != img.Platform || next.Application != img.Application {
		return false
	}
	l := r.Links[0]
	return !next.Remote() || next.Origin.Registry == l.Registry && next.Origin.Repository == l.Repository && next.Origin.Authority == l.Authority
}

func (s *Store) AddScanRule(ctx context.Context, owner string, p ScanPlan, until time.Time) (string, error) {
	if !p.Valid() || !imageaudit.Pin.MatchString(owner) {
		return "", invalid
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > 4096 {
		return "", invalid
	}
	var id string
	e = s.db.QueryRowContext(ctx, "SELECT krino.add_scan_rule($1,$2,$3)", owner, string(b), until).Scan(&id)
	return id, e
}

func (s *Store) ScanRules(ctx context.Context, owner, stop string) ([]ScanRule, error) {
	if !imageaudit.Pin.MatchString(owner) {
		return nil, invalid
	}
	rows, e := s.db.QueryContext(ctx, "SELECT krino.list_scan_rules($1,nullif($2,'')::uuid)", owner, stop)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var rules []ScanRule
	for rows.Next() {
		var raw []byte
		var rule ScanRule
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &rule, json.RejectUnknownMembers(true)) != nil || !rule.Plan.Valid() {
			return nil, invalid
		}
		rules = append(rules, rule)
	}
	return rules, rows.Err()
}

func (s *Store) TickScanRule(ctx context.Context, owner string, r ScanRule, ready bool) error {
	_, e := s.db.ExecContext(ctx, "SELECT krino.tick_scan_rule($1,$2,$3,$4)", owner, r.ID, r.Due, ready)
	return e
}
