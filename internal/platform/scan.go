package platform

import (
	"context"
	"encoding/json/v2"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
)

// ScanLink records analyst intent separately from a verified worker selection.
// A descriptor is never sent to an acquisition endpoint.
type ScanLink struct {
	Registry   string         `json:"registry"`
	Authority  string         `json:"authority"`
	Repository string         `json:"repository"`
	Capture    string         `json:"capture"`
	Image      registry.Image `json:"image"`
}
type ScanRequest struct {
	Selection imageaudit.Selection `json:"selection"`
	Links     []ScanLink           `json:"links"`
}

func (q ScanRequest) AuthorizedSource() bool {
	img := q.Selection.Image
	if !img.Remote() {
		return true
	}
	if len(q.Links) == 0 {
		return false
	}
	for _, l := range q.Links {
		if l.Registry != img.Origin.Registry || l.Authority != img.Origin.Authority || l.Repository != img.Origin.Repository || img.Origin.Index != "" && l.Image.Index != img.Origin.Index || l.Image.Digest != img.Digest || l.Image.Platform != img.Platform {
			return false
		}
	}
	return true
}

type ScanClaim struct {
	ID      string      `json:"id"`
	Token   string      `json:"token"`
	Request ScanRequest `json:"request"`
}
type ScanStatus struct {
	ID        string               `json:"id"`
	State     string               `json:"state"`
	Selection imageaudit.Selection `json:"selection"`
	Engines   map[string]string    `json:"engines"`
	Job       string               `json:"job,omitempty"`
	Available time.Time            `json:"available"`
	Created   time.Time            `json:"created"`
	Attempts  int                  `json:"attempts"`
}

func (s *Store) QueueScans(ctx context.Context, owner string, items []ScanRequest, delay int, until time.Time) ([]string, error) {
	if len(items) < 1 || len(items) > 32 || delay < 0 || delay > 86400 || !imageaudit.Pin.MatchString(owner) {
		return nil, invalid
	}
	seen := map[string]bool{}
	for _, item := range items {
		v := item.Selection
		if !item.AuthorizedSource() || !v.Valid() || seen[v.Image.Digest] || len(item.Links) > 64 {
			return nil, invalid
		}
		seen[v.Image.Digest] = true
		refs := map[ScanLink]bool{}
		for _, l := range item.Links {
			if refs[l] || !principal.MatchString(l.Registry) || l.Image.Digest != v.Image.Digest || l.Image.Platform != v.Image.Platform || l.Image.Tag == "" || l.Capture == "" || l.Authority == "" || l.Repository == "" {
				return nil, invalid
			}
			refs[l] = true
		}
	}
	raw, err := json.Marshal(items)
	if err != nil || len(raw) > 128<<10 {
		return nil, invalid
	}
	rows, err := s.db.QueryContext(ctx, "SELECT krino.enqueue_scans($1,$2,$3,$4)", owner, string(raw), delay, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if len(ids) != len(items) {
		return nil, invalid
	}
	return ids, rows.Err()
}

func (s *Store) ClaimScan(ctx context.Context, policy string) (*ScanClaim, error) {
	var raw []byte
	if e := s.db.QueryRowContext(ctx, "SELECT krino.claim_scan($1)", policy).Scan(&raw); e != nil || len(raw) == 0 {
		return nil, e
	}
	var c ScanClaim
	if json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil || c.Request.Selection.Policy != policy || !c.Request.Selection.Valid() || !c.Request.AuthorizedSource() {
		return nil, invalid
	}
	return &c, nil
}

func (s *Store) AdvanceScan(ctx context.Context, c *ScanClaim, state string, progress map[string]string, body []byte, revision string) bool {
	var engines any
	if progress != nil {
		b, err := json.Marshal(progress)
		if err != nil {
			return false
		}
		engines = string(b)
	}
	var ok bool
	return s.db.QueryRowContext(ctx, "SELECT krino.advance_scan($1,$2,$3,$4,$5,$6)", c.ID, c.Token, state, engines, body, revision).Scan(&ok) == nil && ok
}

func (s *Store) Scans(ctx context.Context, owner, id string, cancel bool) ([]ScanStatus, error) {
	rows, e := s.db.QueryContext(ctx, "SELECT krino.scan_status($1,nullif($2,'')::uuid,$3)", owner, id, cancel)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []ScanStatus{}
	for rows.Next() {
		var raw []byte
		var v ScanStatus
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &v, json.RejectUnknownMembers(true)) != nil || !v.Selection.Valid() {
			return nil, corrupt
		}
		for _, name := range v.Selection.Engines {
			if state := v.Engines[name]; state == "" || state == "queued" || state == "running" || state == "acquiring" || state == "inventory" {
				switch v.State {
				case "running":
					if state == "" {
						v.Engines[name] = "queued"
					}
				case "submitted":
					return nil, corrupt
				default:
					v.Engines[name] = v.State
				}
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) PendingScans(ctx context.Context) (int, error) {
	var n int
	e := s.db.QueryRowContext(ctx, "SELECT krino.scan_pending()").Scan(&n)
	return n, e
}
