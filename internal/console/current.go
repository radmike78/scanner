package console

import (
	"context"
	"net/http"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// CurrentSource resolves exactly one administrator-configured signed stream.
type CurrentSource interface {
	Tenant() string
	Read(context.Context) (*report.Portfolio, error)
}

func configureCurrent(c config, source CurrentSource) (*http.Server, error) {
	if source == nil || c.State != "" || len(c.Tenants) != 1 {
		return nil, errConfig
	}
	t := c.Tenants[0]
	if t.ID != source.Tenant() || t.backend != nil || t.Checkpoint != nil || t.Snapshot != "" || t.Results != "" {
		return nil, errConfig
	}
	for _, m := range t.Members {
		if m.Role != "viewer" && m.Role != "monitor" {
			return nil, errConfig
		}
	}
	t.current = source
	c.Tenants = []tenant{t}
	return configure(c)
}

func ServeCurrent(ctx context.Context, path string, source CurrentSource) error {
	c, err := readConfig(path)
	if err != nil {
		return err
	}
	srv, err := configureCurrent(c, source)
	if err != nil {
		return err
	}
	return listen(ctx, srv)
}

func (ws *workspace) readCurrent(ctx context.Context) (*report.Portfolio, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	p, err := ws.current.Read(ctx)
	if err != nil || ctx.Err() != nil || p == nil || p.Authentication == nil || !keyPattern.MatchString(p.Digest) || !time.Now().Before(p.Authentication.ValidUntil) {
		return nil, errStore
	}
	return p, nil
}
