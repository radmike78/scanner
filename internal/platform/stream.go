package platform

import (
	"bytes"
	"context"
	"regexp"

	"github.com/radmike78/scanner/pkg/report"
)

// ReadStream binds a reader login and the administrator's trust inputs once.
// Request paths cannot select a tenant, policy, key or stream.
type ReadStream struct {
	store        *Store
	tenant, name string
	policy, key  []byte
}

var streamLabel = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

func (s *Store) ReadStream(ctx context.Context, name string, policy, key []byte) (*ReadStream, error) {
	tenant, role, err := s.Ready(ctx)
	if err != nil || role != "reader" || !streamLabel.MatchString(name) || len(policy) == 0 || len(policy) > 4<<20 || len(key) == 0 || len(key) > 4096 {
		return nil, invalid
	}
	return &ReadStream{s, tenant, name, bytes.Clone(policy), bytes.Clone(key)}, nil
}
func (r *ReadStream) Tenant() string { return r.tenant }
func (r *ReadStream) Read(ctx context.Context) (*report.Portfolio, error) {
	// Check membership before and after the verified read. Never reuse an old
	// portfolio when a newer job is pending or trust has changed.
	same := func() bool {
		tenant, role, err := r.store.Ready(ctx)
		return err == nil && role == "reader" && tenant == r.tenant
	}
	if !same() {
		return nil, invalid
	}
	p, err := r.store.Current(ctx, r.name, r.policy, r.key)
	if err != nil || !same() {
		return nil, invalid
	}
	return p, nil
}
