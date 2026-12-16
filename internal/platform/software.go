package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/radmike78/scanner/pkg/provenance/blobproof"
	"github.com/radmike78/scanner/pkg/report"
)

type SoftwareAuthority struct {
	Public []byte
	Pin    string
}
type SoftwareEvent struct {
	Job        string                  `json:"job"`
	Created    bool                    `json:"created"`
	Status     string                  `json:"status"`
	NextDigest string                  `json:"input_sha256"`
	Changes    []report.SoftwareNotice `json:"notices"`
}
type softwareHead struct {
	job, parent, state               string
	body, signature, previous, input []byte
}

func (s *Store) softwareHead(ctx context.Context, root string) (softwareHead, error) {
	var h softwareHead
	err := s.db.QueryRowContext(ctx, "SELECT * FROM krino.software_latest($1)", root).Scan(&h.job, &h.parent, &h.body, &h.signature, &h.state, &h.previous, &h.input)
	return h, err
}

func (s *Store) originalSoftware(ctx context.Context, root string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, "SELECT source FROM krino.evidence($1) WHERE fmt='results'", root).Scan(&b)
	if err != nil {
		return nil, err
	}
	file, err := report.ReadFiles(b)
	if err != nil || len(file.Sources) != 3 || !file.Captured.Equal(file.Inventory.Captured) {
		return nil, invalid
	}
	_, _, err = s.Evidence(ctx, root)
	return b, err
}

func (key SoftwareAuthority) decode(tenant, root string, body, sig []byte) (report.SoftwareReview, error) {
	var a report.SoftwareReview
	if len(body) > 1<<20 {
		return a, invalid
	}
	if _, err := blobproof.VerifyPrivate(body, key.Public, sig, nil, nil, key.Pin); err != nil {
		return a, err
	}
	if json.Unmarshal(body, &a, json.RejectUnknownMembers(true)) != nil || a.Tenant != tenant || a.Baseline != root {
		return a, invalid
	}
	return a, nil
}

// ApplySoftware serializes through a conditional DB append. Never advance
// from an operator-selected old revision or a different tenant's receipt.
func (s *Store) ApplySoftware(ctx context.Context, root string, key SoftwareAuthority, body, sig []byte) (SoftwareEvent, error) {
	var result SoftwareEvent
	tenant, role, err := s.Ready(ctx)
	if err != nil || role != "manager" {
		return result, invalid
	}
	a, err := key.decode(tenant, root, body, sig)
	if err != nil {
		return result, err
	}
	h, err := s.softwareHead(ctx, root)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		h.job = root
		h.input, err = s.originalSoftware(ctx, root)
		if err != nil {
			return result, err
		}
	case err != nil:
		return result, err
	case bytes.Equal(body, h.body):
		if !bytes.Equal(sig, h.signature) || !time.Now().Before(a.Expires) || h.state == "failed" || h.state == "timed_out" || h.state == "cancelled" {
			return result, invalid
		}
		return SoftwareEvent{Job: h.job, Status: h.state, NextDigest: fmt.Sprintf("%x", sha256.Sum256(h.input))}, nil
	}
	if a.Previous != h.job {
		return result, invalid
	}
	data, _, changes, err := report.ReviewSoftware(h.input, a, time.Now())
	if err != nil {
		return result, err
	}
	hash := sha256.Sum256(h.input)
	err = s.db.QueryRowContext(ctx, "SELECT krino.software_add($1,$2,$3,$4,$5,$6,$7,$8,$9)", root, h.job, hash[:], body, sig, a.Issued, a.Expires, a.Feed, data).Scan(&result.Job)
	if err != nil {
		return SoftwareEvent{}, err
	}
	result.NextDigest = fmt.Sprintf("%x", sha256.Sum256(data))
	result.Created = true
	result.Status = "queued"
	result.Changes = changes
	return result, nil
}

// CurrentSoftware authenticates the review on each read. Imported observations
// remain partial, even when the signature and all stored bytes agree.
func (s *Store) CurrentSoftware(ctx context.Context, root string, key SoftwareAuthority) (*report.Portfolio, error) {
	tenant, role, err := s.Ready(ctx)
	if err != nil || role != "reader" && role != "manager" {
		return nil, invalid
	}
	h, err := s.softwareHead(ctx, root)
	if err != nil || h.state != "partial" {
		return nil, invalid
	}
	a, err := key.decode(tenant, root, h.body, h.signature)
	if err != nil || a.Previous != h.parent {
		return nil, corrupt
	}
	data, p, changes, err := report.ReviewSoftware(h.previous, a, time.Now())
	if err != nil || !bytes.Equal(data, h.input) {
		return nil, corrupt
	}
	_, stored, err := s.Evidence(ctx, h.job)
	if err != nil || stored.Digest != p.Digest {
		return nil, corrupt
	}
	latest, err := s.softwareHead(ctx, root)
	if err != nil || latest.job != h.job || !time.Now().Before(a.Expires) {
		return nil, invalid
	}
	p.Software = &report.SoftwareProof{Job: h.job, Previous: h.parent, Approval: fmt.Sprintf("%x", sha256.Sum256(h.body)), Reviewer: key.Pin, Expires: a.Expires, Lifecycle: a.Lifecycle, Notices: changes}
	return p, nil
}

// SoftwareContext gives the approver the identifiers for the next signed
// decision. Never infer scope from a filename or copy prior findings as truth.
type SoftwareContext struct {
	Review    report.SoftwareReview `json:"review_template"`
	Inventory *report.FileInventory `json:"inventory"`
}

func (s *Store) SoftwareContext(ctx context.Context, root string) (SoftwareContext, error) {
	tenant, role, err := s.Ready(ctx)
	if err != nil || role != "reader" && role != "manager" {
		return SoftwareContext{}, invalid
	}
	base, err := s.originalSoftware(ctx, root)
	if err != nil {
		return SoftwareContext{}, err
	}
	file, err := report.ReadFiles(base)
	if err != nil {
		return SoftwareContext{}, err
	}
	prev := root
	h, err := s.softwareHead(ctx, root)
	if err == nil {
		if h.state == "queued" || h.state == "running" {
			return SoftwareContext{}, invalid
		}
		prev = h.job
		base = h.input
	} else if !errors.Is(err, sql.ErrNoRows) {
		return SoftwareContext{}, err
	}
	return SoftwareContext{Review: report.SoftwareReview{Schema: "krino.software-review/v1", Tenant: tenant,
		Baseline: root, Previous: prev, PreviousSHA: fmt.Sprintf("%x", sha256.Sum256(base)), Application: file.Application, Artifact: file.Artifact}, Inventory: file.Inventory}, nil
}
