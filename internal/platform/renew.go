package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

type Renewal struct {
	Job     string `json:"job"`
	Created bool   `json:"created"`
}

// Track pins an administrator-supplied policy before processing any producer
// data. A new feed revision immediately removes the old job from current use.
func (s *Store) Track(ctx context.Context, stream string, policy []byte, interval int) error {
	var from, until time.Time
	var err error
	if report.IsPodPolicy(policy) {
		var p report.PodPolicy
		p, err = report.ParsePodPolicy(policy, time.Now())
		from, until = p.From, p.Expires
	} else {
		from, until, err = report.CoverageWindow(policy, time.Now())
	}
	if err != nil {
		return err
	}
	pin := sha256.Sum256(policy)
	_, err = s.db.ExecContext(ctx, "SELECT krino.track($1,$2,$3,$4,$5)", stream, pin[:], from, until, interval)
	return err
}

func verifyRenewal(raw, sig, key, policy []byte) (*report.Portfolio, error) {
	if len(raw) > 4<<20 || len(policy) > 4<<20 {
		return nil, invalid
	}
	if report.IsPodPolicy(policy) {
		return report.VerifyPodSnapshot(raw, sig, key, policy, time.Now())
	}
	p, err := report.ReadVerifiedPortfolio(bytes.NewReader(raw), bytes.NewReader(sig), bytes.NewReader(key), bytes.NewReader(policy), "", time.Now())
	if err != nil {
		return nil, err
	}
	// Do not submit a payload that would lose a policy-inferred gap when
	// processed by the ordinary snapshot worker. Explicit failures are valid.
	_, declared, err := normalize("snapshot", raw)
	if err != nil || p.Totals != declared.Totals || len(p.Coverage) != len(declared.Coverage) {
		return nil, corrupt
	}
	return p, nil
}

func (s *Store) Renew(ctx context.Context, stream string, policy, key, sig []byte, r Request) (Renewal, error) {
	if r.Format != "snapshot" || r.CacheSeconds != 0 || r.Feed != "" {
		return Renewal{}, invalid
	}
	p, err := verifyRenewal(r.Source, sig, key, policy)
	if err != nil {
		return Renewal{}, err
	}
	pin := sha256.Sum256(policy)
	var rec Renewal
	err = s.db.QueryRowContext(ctx, "SELECT * FROM krino.renew($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)", stream, pin[:], r.Source, sig, p.Captured, p.Authentication.ValidUntil, r.Need.CPU, r.Need.Memory, r.Need.Scratch, r.Timeout, r.Attempts).Scan(&rec.Job, &rec.Created)
	return rec, err
}

// Current requires independent trust inputs on every read. Never fall back to
// a historical job if the latest is pending, failed, expired or superseded.
func (s *Store) Current(ctx context.Context, stream string, policy, key []byte) (*report.Portfolio, error) {
	pin := sha256.Sum256(policy)
	latest := func() (string, []byte, time.Time, error) {
		var job string
		var sig []byte
		var due time.Time
		err := s.db.QueryRowContext(ctx, "SELECT * FROM krino.latest_evidence($1,$2)", stream, pin[:]).Scan(&job, &sig, &due)
		return job, sig, due, err
	}
	id, sig, due, err := latest()
	if err != nil {
		return nil, err
	}
	body, _, err := s.Evidence(ctx, id)
	if err != nil {
		return nil, err
	}
	p, err := verifyRenewal(body, sig, key, policy)
	if err != nil {
		return nil, err
	}
	next, _, _, err := latest()
	if err != nil || next != id || !time.Now().Before(due) {
		return nil, invalid
	}
	if due.Before(p.Authentication.ValidUntil) {
		p.Authentication.ValidUntil = due
	}
	return p, nil
}
