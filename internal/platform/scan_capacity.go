package platform

import (
	"context"
	"encoding/json/v2"
)

// ScanResources counts image selections, simultaneous scanner tasks and
// engine reservations. Each selected engine is held for the whole lease.
type ScanResources struct {
	Workers int `json:"workers"`
	Slots   int `json:"slots"`
	Krino   int `json:"krino"`
	Trivy   int `json:"trivy"`
	Grype   int `json:"grype"`
	Clair   int `json:"clair"`
}

type ScanLimits struct {
	Tenant   string `json:"tenant"`
	Revision int64  `json:"revision"`
	ScanResources
}

type ScanCapacity struct {
	Limits   ScanLimits    `json:"limits"`
	Reserved ScanResources `json:"reserved"`
}

func (s *Store) ScanCapacity(ctx context.Context) (ScanCapacity, error) {
	return s.readScanCapacity(ctx, "SELECT krino.scan_capacity()")
}

// SetScanLimits compares both the intended tenant and the previously read
// revision inside the same transaction as admission and audit recording.
func (s *Store) SetScanLimits(ctx context.Context, l ScanLimits) (ScanCapacity, error) {
	return s.readScanCapacity(ctx, "SELECT krino.set_scan_limits($1,$2,$3,$4,$5,$6,$7,$8)",
		l.Tenant, l.Revision, l.Workers, l.Slots, l.Krino, l.Trivy, l.Grype, l.Clair)
}

func (s *Store) readScanCapacity(ctx context.Context, query string, args ...any) (ScanCapacity, error) {
	var raw []byte
	var capacity ScanCapacity
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&raw); err != nil {
		return ScanCapacity{}, err
	}
	if err := json.Unmarshal(raw, &capacity, json.RejectUnknownMembers(true)); err != nil {
		return ScanCapacity{}, corrupt
	}
	return capacity, nil
}
