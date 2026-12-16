// Package automation authorizes isolated local lab work only.
// There is no production method or remote inventory.
package automation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

type inventory struct {
	Tenant    string `json:"tenant"`
	Target    string `json:"target"`
	Image     string `json:"image_id"`
	Provider  string `json:"provider"`
	Authority string `json:"approver_hex"`
}

type permit struct {
	Plan      *packagePlan `json:"plan,omitempty"`
	Schema    string       `json:"schema"`
	Inventory string       `json:"inventory_sha256"`
	Snapshot  string       `json:"snapshot_sha256"`
	Coverage  string       `json:"coverage_sha256"`
	Nonce     string       `json:"nonce"`
	Issued    time.Time    `json:"issued_at"`
	Expires   time.Time    `json:"expires_at"`
	Package   string       `json:"package_name"`
	Installed string       `json:"installed_version"`
	Candidate string       `json:"candidate_version"`
}

// Only these fields cross the provider boundary. No credential, host or
// customer advisory text is available to a role.
type request struct {
	Selector  *localSelector `json:"selector,omitempty"`
	Package   string         `json:"package_name"`
	Installed string         `json:"installed_version"`
	Candidate string         `json:"candidate_version"`
	Request   string         `json:"request"`
}
type observation struct {
	Guest     *guestResult `json:"guest,omitempty"`
	Request   string       `json:"request"`
	Completed []string     `json:"completed"`
	State     string       `json:"state"`
}
type provider interface {
	preflight(context.Context, string, request) (observation, error)
}

var (
	denied  = errors.New("lab preflight denied: check inventory, signatures, coverage, campaign and authorization window")
	failed  = errors.New("lab preflight incomplete: inspect the private reservation and result before requesting another permit")
	ident   = hostID
	pkg     = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,79}$`)
	version = regexp.MustCompile(`^[0-9][A-Za-z0-9.+:~-]{0,95}$`)
	stages  = []string{"scope", "installed", "version", "simulation", "package_health"}
)

// Encode keeps CLI and durable records consistent, including empty check lists.
func (r Receipt) Encode() ([]byte, error) { return json.Marshal(r) }

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func read(root *os.Root, name string, limit int64) ([]byte, error) {
	f, n, err := fileguard.LocalFile(root, name, limit, true)
	if err != nil {
		return nil, denied
	}
	b, err := io.ReadAll(io.LimitReader(f, n+1))
	if errors.Join(err, f.Close()) != nil || int64(len(b)) != n {
		return nil, denied
	}
	return b, nil
}

func reserve(root *os.Root, name string, b []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("cannot reserve private record: check replay or storage failure")
	}
	_, err = f.Write(b)
	if errors.Join(err, f.Sync(), f.Close()) != nil {
		return failed
	}
	dir, err := root.Open(".")
	if err != nil {
		return failed
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func eligible(p *report.Portfolio, i inventory, a permit) bool {
	if p.Authentication == nil || p.Authentication.Gaps != 0 || a.Coverage != p.Authentication.PolicyDigest || a.Snapshot != p.Digest || a.Issued.Before(p.Captured) || a.Expires.After(p.Authentication.ValidUntil) {
		return false
	}
	for _, c := range p.Campaigns {
		if c.Wave != 1 || len(c.Blocks) != 0 || c.Component != a.Package || c.Installed != a.Installed || c.Action != a.Package+"="+a.Candidate || !slices.Equal(c.Assets, []string{i.Target}) || c.Start == nil || !a.Expires.Before(*c.Start) || !a.Expires.Before(p.Authentication.ValidUntil) {
			continue
		}
		want := report.PackageScope{Ecosystem: "deb", Distribution: "debian-13", Platform: "linux/amd64", Stream: "trixie"}
		if a.Plan != nil {
			if !a.Plan.matches(a, c, p.Maintenance[i.Target]) {
				continue
			}
		} else if c.Package == nil || *c.Package != want {
			continue
		}
		for _, idx := range c.Findings {
			f := p.Findings[idx]
			if a.Plan != nil && a.Plan.Guest != nil && a.Plan.Guest.Fleet != nil {
				l := a.Plan.Guest.Fleet
				if l.App != f.App || !l.Valid() {
					return false
				}
			}
			if f.Kind != "host" || len(f.Evidence) == 0 || f.Intelligence.Incident || f.Decision != nil || f.Conflict {
				return false
			}
			for _, e := range f.Evidence {
				if a.Plan != nil && (e.Context == nil || e.Context.Advisory == nil ||
					a.Plan.Guest != nil && a.Plan.Guest.Fix != e.Context.Advisory.Fix || e.Context.Advisory.Reference != a.Plan.Advisories[f.Advisory] ||
					!slices.Contains([]string{"vendor_patch", "vendor_backport", "upgrade"}, e.Context.Advisory.Fix)) {
					return false
				}
				if e.Status != "complete" || e.Disposition != "affected" || e.Proposal != c.Action {
					return false
				}
			}
			if f.Intelligence.Confidence != "reported" {
				return false
			}
		}
		return len(c.Findings) > 0
	}
	return false
}

func authorize(root *os.Root, now time.Time) (inventory, permit, []byte, error) {
	var i inventory
	var a permit
	invalid := func() (inventory, permit, []byte, error) { return inventory{}, permit{}, nil, denied }
	cfg, err := read(root, "inventory.json", 4096)
	if err != nil || json.Unmarshal(cfg, &i, json.RejectUnknownMembers(true)) != nil || !ident.MatchString(i.Tenant) || !ident.MatchString(i.Target) || !hash.MatchString(i.Image) || i.Image == strings.Repeat("0", 64) || i.Provider != "ansible-runner" || !hash.MatchString(i.Authority) {
		return invalid()
	}
	pub, err := hex.DecodeString(i.Authority)
	if err != nil {
		return invalid()
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pub))
	if err != nil {
		return invalid()
	}
	raw, err := read(root, "permit.json", 4096)
	if err != nil {
		return invalid()
	}
	sig, err := read(root, "permit.sig", 64)
	if err != nil || !ed25519.Verify(pub, raw, sig) || json.Unmarshal(raw, &a, json.RejectUnknownMembers(true)) != nil ||
		!(a.Schema == "krino.lab-preflight/v1" && a.Plan == nil || a.Plan != nil && (a.Schema == "krino.package-lab/v1" && !isGuest(a.Plan.Profile) || a.Schema == "krino.guest-lab/v1" && isGuest(a.Plan.Profile))) || a.Inventory != digest(cfg) || !hash.MatchString(a.Nonce) || a.Issued.After(now) || a.Expires.Sub(a.Issued) > time.Hour || !now.Add(time.Minute).Before(a.Expires) ||
		!pkg.MatchString(a.Package) || !version.MatchString(a.Installed) || !version.MatchString(a.Candidate) {
		return invalid()
	}
	var docs []io.Reader
	for _, name := range []string{"snapshot.json", "snapshot.sig", "producer.pem", "coverage.json"} {
		data, err := read(root, name, 4<<20)
		if err != nil {
			return invalid()
		}
		docs = append(docs, bytes.NewReader(data))
	}
	p, err := report.ReadVerifiedPortfolio(docs[0], docs[1], docs[2], docs[3], "", now)
	if err != nil || !eligible(p, i, a) || digest(der) == p.Authentication.KeyDigest {
		return invalid()
	}
	return i, a, raw, nil
}

// Check uses a persistent private directory for one tenant. Never reset its
// nonce ledger when replacing inputs. The receipt cannot authorize a change.
func Check(ctx context.Context, path string) (Receipt, error) {
	return run(ctx, path, runner{})
}

func run(ctx context.Context, path string, worker provider) (receipt Receipt, err error) {
	return dispatch(ctx, path, worker, false)
}

func dispatch(ctx context.Context, path string, worker provider, packageTrial bool) (receipt Receipt, err error) {
	root, err := fileguard.LocalRoot(path, true)
	if err != nil {
		return receipt, denied
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	i, a, raw, err := authorize(root, time.Now())
	if err != nil {
		return receipt, err
	}
	if (a.Plan != nil) != packageTrial {
		return receipt, denied
	}
	expected, success := stages, "preflight_passed"
	timeout := 50 * time.Second
	guest := a.Schema == "krino.guest-lab/v1"
	var selector *localSelector
	if plan := a.Plan; plan != nil {
		selector = &localSelector{Profile: plan.Profile, Distribution: plan.Scope.Distribution, Repository: plan.Repository, Catalog: plan.Catalog}
		expected, success = []string{"catalog", "baseline", "resolution", "candidate", "recovery"}, "package_rehearsed"
		if guest {
			timeout = 23 * time.Minute
			if !time.Now().Add(timeout + 5*time.Second).Before(a.Expires) {
				return receipt, denied
			}
			selector.Target, selector.Disk, selector.Fix = i.Target, plan.Guest.Disk, plan.Guest.Fix
			for id, ref := range plan.Advisories {
				selector.Advisory, selector.Reference = id, ref
			}
			expected, success = guestChecks, "guest_rehearsed"
		} else if plan.Profile == "dnf-resolution/v1" {
			expected, success = []string{"catalog", "baseline", "resolution"}, "resolution_only"
		}
	}
	if ctx.Err() != nil {
		return receipt, ctx.Err()
	}
	if err = reserve(root, a.Nonce+".reserved", raw); err != nil {
		return receipt, err
	}
	id := digest(raw)
	receipt = Receipt{Permit: id, Started: time.Now().UTC(), State: "failed"}
	if guest {
		receipt.Trial = approvedTrial(i, a)
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !receipt.Started.Before(a.Issued) && receipt.Started.Add(timeout+5*time.Second).Before(a.Expires) {
		result, runErr := worker.preflight(checkCtx, i.Image, request{selector, a.Package, a.Installed, a.Candidate, id})
		if checkCtx.Err() != nil {
			receipt.State = "cancelled"
			if errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
				receipt.State = "timeout"
			}
		} else if runErr == nil && result.Request == id && len(result.Completed) <= len(expected) && slices.Equal(result.Completed, expected[:len(result.Completed)]) {
			if guest {
				receipt.Guest = result.Guest
			}
			receipt.Checks = result.Completed
			if (!guest && result.Guest == nil || guest && result.Guest.consistent()) && result.State == success && len(receipt.Checks) == len(expected) && time.Now().Before(a.Expires) {
				receipt.State = success
			}
		}
	}
	receipt.Finished = time.Now().UTC()
	if !receipt.Finished.Before(a.Expires) || receipt.Finished.Before(receipt.Started) || checkCtx.Err() != nil && receipt.State == success {
		receipt.State = "failed"
	}
	if guest && receipt.State != success {
		receipt.State = "quarantined"
	}
	b, err := receipt.Encode()
	if err != nil || reserve(root, a.Nonce+".result", b) != nil {
		return Receipt{}, failed
	}
	if receipt.State != success {
		return receipt, errors.Join(failed, checkCtx.Err())
	}
	return receipt, nil
}

func approvedTrial(i inventory, a permit) *TrialInfo {
	for id, ref := range a.Plan.Advisories {
		return &TrialInfo{Tenant: i.Tenant, Target: i.Target, Link: a.Plan.Guest.Fleet, Profile: a.Plan.Profile, Distribution: a.Plan.Scope.Distribution, Component: a.Package, Installed: a.Installed, Candidate: a.Candidate, Advisory: id, Reference: ref, Fix: a.Plan.Guest.Fix, Disk: a.Plan.Guest.Disk, Catalog: a.Plan.Catalog, Image: i.Image}
	}
	return nil
}
