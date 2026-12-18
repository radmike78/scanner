package platform

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"time"

	"github.com/radmike78/scanner/pkg/registry"
)

// PollRegistry only accepts a policy from the separate administrator CLI.
// Hold a per-connection lease, with no row locks, during bounded I/O. A crash
// rolls back the transaction and makes the poll eligible again.
func (s *Store) PollRegistry(ctx context.Context, c registry.Connection) (string, error) {
	tenant, kind, e := s.Ready(ctx)
	if e != nil || tenant != c.Tenant || kind != "manager" || !c.Valid() {
		return "", invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{})
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SET LOCAL idle_in_transaction_session_timeout='105s'"); e != nil {
		return "", e
	}
	var ok bool
	if e = tx.QueryRowContext(ctx, "select krino.poll_registry($1,$2)", c.ID, c.Host).Scan(&ok); e != nil {
		return "", e
	}
	if !ok {
		return "not_due_or_busy", nil
	}
	result := c.Discover(ctx)
	b, e := json.Marshal(result)
	if e != nil {
		return "", e
	}
	if _, e = tx.ExecContext(ctx, "select krino.record_registry($1,$2,$3)", c.ID, c.Interval, string(b)); e != nil {
		return "", e
	}
	return result.State, tx.Commit()
}

// ImageLink is an analyst's scoped association of an existing report.
// A link never grants permission to the underlying report or changes its trust.
type ImageLink struct {
	ID         string         `json:"id,omitempty"`
	Version    int            `json:"version"`
	Job        string         `json:"job"`
	Registry   string         `json:"registry"`
	Authority  string         `json:"authority"`
	Repository string         `json:"repository"`
	Capture    string         `json:"capture"`
	Image      registry.Image `json:"image"`
	Snapshot   string         `json:"snapshot"`
	Reason     string         `json:"reason"`
	Profile    string         `json:"profile"`
	Revision   string         `json:"revision,omitempty"`
	Source     string         `json:"source,omitempty"`
	At         time.Time      `json:"at,omitzero"`
	Due        time.Time      `json:"due,omitzero"`
	Actor      string         `json:"actor,omitempty"`
	Latest     string         `json:"latest,omitempty"`
	Current    bool           `json:"current,omitempty"`
}

func (s *Store) MapReport(ctx context.Context, l ImageLink) (string, error) {
	if l.Version != 1 || l.ID != "" || l.Source != "" || l.Current || l.Actor != "" || l.Revision != "" || l.Latest != "" || !l.At.IsZero() || !l.Due.IsZero() ||
		!principal.MatchString(l.Registry) || !principal.MatchString(l.Profile) || !imagePin.MatchString(l.Image.Digest) || l.Image.Index != "" && !imagePin.MatchString(l.Image.Index) ||
		l.Image.Index == l.Image.Digest || l.Image.Tag == "" || l.Image.Platform == "" || len(l.Reason) > 256 {
		return "", invalid
	}
	_, p, err := s.Evidence(ctx, l.Job)
	if err != nil || p.Digest != l.Snapshot || len(p.Coverage) == 0 || len(p.Inventories) > 0 {
		return "", invalid
	}
	for _, run := range p.Coverage {
		if run.Asset != l.Image.Digest || run.Kind != "container" && run.Kind != "oci_image" || run.Image != nil && run.Image.Platform != l.Image.Platform {
			return "", invalid
		}
	}
	for _, f := range p.Findings {
		for _, e := range f.Evidence {
			if e.Package != nil && e.Package.Platform != l.Image.Platform {
				return "", invalid
			}
		}
	}
	descriptor, err := json.Marshal(l.Image)
	if err != nil {
		return "", invalid
	}
	var id string
	err = s.db.QueryRowContext(ctx, "SELECT krino.link_image($1,$2,$3,$4,$5,$6,$7,$8,$9)", l.Job, l.Registry, l.Authority, l.Capture, l.Repository, string(descriptor), l.Snapshot, l.Profile, l.Reason).Scan(&id)
	return id, err
}

func (s *Store) ImageLinks(ctx context.Context) (map[string][]ImageLink, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM krino.image_links_for_review() UNION ALL SELECT * FROM krino.scan_links()")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]ImageLink{}
	for rows.Next() {
		var l ImageLink
		var b []byte
		if rows.Scan(&b) != nil || json.Unmarshal(b, &l, json.RejectUnknownMembers(true)) != nil || l.Version != 1 {
			return nil, corrupt
		}
		out[l.Job] = append(out[l.Job], l)
	}
	return out, rows.Err()
}
