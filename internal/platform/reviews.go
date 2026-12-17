package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
)

// Reviews is bound to one terminal job, digest and database session identity.
// No request decides which tenant or job to open.
type Reviews struct {
	scanners            []string
	store               *Store
	job, tenant, format string
	digest, raw         []byte
}

func (s *Store) Reviews(ctx context.Context, job string) (*Reviews, error) {
	tenant, kind, err := s.Ready(ctx)
	if err != nil || kind != "console" {
		return nil, invalid
	}
	r := &Reviews{store: s, job: job, tenant: tenant}
	var gaps, instances int
	err = s.db.QueryRowContext(ctx, "SELECT * FROM krino.review_input($1)", job).Scan(&r.format, &r.raw, &r.digest, &gaps, &instances)
	if err != nil {
		return nil, err
	}
	data, p, err := normalize(r.format, r.raw)
	h := sha256.Sum256(data)
	if err != nil || !bytes.Equal(h[:], r.digest) || p.Totals.Gaps != gaps || p.Totals.Instances != instances {
		return nil, corrupt
	}
	if r.format == "profiled" {
		p, raw, e := splitProfile(r.raw)
		if e != nil {
			return nil, e
		}
		r.raw, r.format, r.scanners = raw, "results", p.Scanners
	}
	return r, nil
}
func (r *Reviews) Scanners() []string { return append([]string(nil), r.scanners...) }
func (r *Reviews) Source() (string, string, []byte, string) {
	return r.tenant, r.format, bytes.Clone(r.raw), fmt.Sprintf("%x", r.digest)
}
func (r *Reviews) Since(ctx context.Context, revision int) ([][]byte, error) {
	rows, err := r.store.db.QueryContext(ctx, "SELECT * FROM krino.review_since($1,$2,$3)", r.job, r.digest, revision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result [][]byte
	size := 0
	for rows.Next() {
		var seq int
		var entry []byte
		if err := rows.Scan(&seq, &entry); err != nil {
			return nil, err
		}
		size += len(entry)
		if seq != max(1, revision)+len(result) || size > 8<<20 {
			return nil, corrupt
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}
func (r *Reviews) Append(ctx context.Context, revision int, raw []byte) (bool, error) {
	var ok bool
	err := r.store.db.QueryRowContext(ctx, "SELECT krino.append_review($1,$2,$3,$4)", r.job, r.digest, revision, raw).Scan(&ok)
	return ok, err
}
