package console

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net/http"
	"time"
)

// ReviewBackend keeps database drivers out of standalone CLI builds. Since
// includes the last known event as a continuity check on incremental reads.
type ReviewBackend interface {
	Source() (tenant, format string, source []byte, digest string)
	Since(context.Context, int) ([][]byte, error)
	Append(context.Context, int, []byte) (bool, error)
}

func configureBackend(c config, backend ReviewBackend) (*http.Server, error) {
	if backend == nil || len(c.Tenants) != 1 || c.State != "" || c.Tenants[0].Snapshot != "" || c.Tenants[0].Results != "" {
		return nil, errConfig
	}
	c.Tenants = []tenant{c.Tenants[0]}
	c.Tenants[0].backend = backend
	return configure(c)
}

func ServeBackend(ctx context.Context, path string, backend ReviewBackend) error {
	c, err := readConfig(path)
	if err != nil {
		return err
	}
	server, err := configureBackend(c, backend)
	if err != nil {
		return err
	}
	return listen(ctx, server)
}

func (ws *workspace) sync(ctx context.Context) error {
	if ws.backend == nil {
		return nil
	}
	ws.mu.Lock()
	defer ws.mu.Unlock()
	if ws.blocked {
		return errStore
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	n := len(ws.events)
	rows, err := ws.backend.Since(ctx, n)
	if err != nil {
		return errStore
	}
	if n > 0 {
		last, err := json.Marshal(ws.events[n-1])
		if err != nil || len(rows) == 0 || !bytes.Equal(last, rows[0]) {
			ws.blocked = true
			return errStore
		}
		rows = rows[1:]
	}
	for _, raw := range rows {
		var event Event
		if json.Unmarshal(raw, &event, json.RejectUnknownMembers(true)) != nil || !ws.allowed(event, roleFor(event)) {
			ws.blocked = true
			return errStore
		}
		ws.events = append(ws.events, event)
		ws.record(event)
	}
	if len(rows) > 0 {
		data, err := json.Marshal(ledger{"krino.review-log/v1", ws.id, ws.portfolio.Digest, ws.events})
		if err != nil || len(data) > 8<<20 {
			ws.blocked = true
			return errStore
		}
	}
	return nil
}
