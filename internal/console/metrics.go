package console

import (
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// Counters are local to one tenant and one process lifetime. No request data,
// user-supplied labels or tenant names are accepted by the exporter.
type counters struct {
	denied          atomic.Uint64
	limited         atomic.Uint64
	busy            atomic.Uint64
	conflicts       atomic.Uint64
	committed       atomic.Uint64
	storageFailures atomic.Uint64
}

func (s *service) event(name string) {
	if s.logger != nil {
		s.logger.Info("console", "event", name)
	}
}

// Do not copy the full decision log on each probe or hold a lock while
// writing to a client. A blocked store never gives a successful readiness.
func (ws *workspace) probe() (int, bool) {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return len(ws.events), !ws.blocked
}

func (ws *workspace) metrics(w io.Writer, view *report.Portfolio, events int, expiry time.Time) error {
	values := []struct {
		name, kind string
		value      any
	}{
		{"assessment_timestamp_seconds", "gauge", view.Captured.Unix()},
		{"incomplete_runs", "gauge", view.Totals.Gaps},
		{"review_events", "gauge", events},
		{"review_capacity", "gauge", maxEvents},
		{"client_expiry_timestamp_seconds", "gauge", expiry.Unix()},
		{"access_denials_total", "counter", ws.counts.denied.Load()},
		{"rate_limited_total", "counter", ws.counts.limited.Load()},
		{"busy_responses_total", "counter", ws.counts.busy.Load()},
		{"rejected_transitions_total", "counter", ws.counts.conflicts.Load()},
		{"committed_transitions_total", "counter", ws.counts.committed.Load()},
		{"store_failures_total", "counter", ws.counts.storageFailures.Load()},
	}
	for _, v := range values {
		if _, err := fmt.Fprintf(w, "# TYPE krino_console_%s %s\nkrino_console_%s %v\n", v.name, v.kind, v.name, v.value); err != nil {
			return err
		}
	}
	return nil
}

func eventLog(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }
