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
