package rebase

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/verify"
)

// Approval grants only offline, deterministic construction. Its three
// references are manifest digests, never tags or archive filenames.
type Approval struct {
	Profile     string          `json:"profile_sha256,omitempty"`
	Schema      string          `json:"schema"`
	Tenant      string          `json:"tenant"`
	Platform    string          `json:"platform"`
	Original    string          `json:"original"`
	Base        string          `json:"base"`
	Replacement string          `json:"replacement"`
	Issued      time.Time       `json:"issued"`
	Expires     time.Time       `json:"expires"`
	Changes     []PackageChange `json:"changes"`
}

// CandidateReview describes untested bytes. No finding or closure is inferred.
type CandidateReview struct {
	OriginalInventorySHA  string `json:"original_inventory_sha256,omitempty"`
	CandidateInventorySHA string `json:"candidate_inventory_sha256,omitempty"`
	originalInventory     []byte
	candidateInventory    []byte
	Profile               string            `json:"profile_sha256,omitempty"`
	Resolution            string            `json:"resolution_sha256,omitempty"`
	SolverJob             string            `json:"solver_job_sha256,omitempty"`
	Advisories            map[string]string `json:"advisories,omitempty"`
	Schema                string            `json:"schema"`
	State                 string            `json:"state"`
	Tenant                string            `json:"tenant"`
	Platform              string            `json:"platform"`
	Original              string            `json:"original"`
	Base                  string            `json:"base"`
	Replacement           string            `json:"replacement"`
	Candidate             string            `json:"candidate"`
	Archive               string            `json:"archive_sha256"`
	Approval              string            `json:"approval_sha256"`
	Key                   string            `json:"key_sha256"`
	ApplicationLayers     []string          `json:"application_layers"`
	Changes               []PackageChange   `json:"changes"`
	Holds                 []string          `json:"holds"`
}

var (
	digest    = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	scope     = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	errDenied = errors.New("missing, invalid or expired offline construction approval")
	errLayers = errors.New("cannot separate application layers from approved bases")
	errImage  = errors.New("unsupported, incomplete or unverified offline image")
	errDrift  = errors.New("distribution, package inventory or version changes differ from the approved upgrade")
)

func sum(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func (a Approval) valid(tenant string, now time.Time) bool {
	return ((a.Schema == "krino.rebase/v1" && a.Profile == "") || (a.Schema == "krino.rebase/v2" && realHash(a.Profile))) && a.Tenant == tenant && scope.MatchString(tenant) &&
		digest.MatchString(a.Original) && digest.MatchString(a.Base) && digest.MatchString(a.Replacement) &&
		a.Base != a.Replacement && a.Base != a.Original && a.Original != a.Replacement &&
		(a.Platform == "linux/amd64" || a.Platform == "linux/arm64" || a.Platform == "linux/arm64/v8") &&
		!now.Before(a.Issued) && now.Before(a.Expires) && a.Expires.Sub(a.Issued) <= 24*time.Hour &&
		len(a.Changes) >= 1 && len(a.Changes) <= 128
}

// VerifyApproval lets the worker reject unauthorized jobs before loading
// any images. Construction independently verifies the approval again.
func VerifyApproval(tenant string, authority ed25519.PublicKey, approval, signature []byte) (Approval, error) {
	var a Approval
	if len(approval) > 64<<10 || len(authority) != ed25519.PublicKeySize ||
		!ed25519.Verify(authority, approval, signature) ||
		json.Unmarshal(approval, &a, json.RejectUnknownMembers(true)) != nil || !a.valid(tenant, time.Now()) {
		return Approval{}, errDenied
	}
	return a, nil
}

// BuildOCI keeps all original inputs intact. The isolated caller must supply
// an independently pinned tenant construction key and private, immutable input
// buffers. No registry, executable, filesystem extraction or signing key is used.
func BuildOCI(ctx context.Context, tenant string, authority ed25519.PublicKey, approval, signature, original, base, replacement []byte) ([]byte, *CandidateReview, error) {
	return BuildWithProfile(ctx, tenant, authority, approval, signature, original, base, replacement, OfflineProfile{})
}

// BuildWithProfile requires independent approval of all nondefault budgets.
// The solver result, when supplied, can only restrict the approved changes.
func BuildWithProfile(ctx context.Context, tenant string, authority ed25519.PublicKey, approval, signature, original, base, replacement []byte, profile OfflineProfile) ([]byte, *CandidateReview, error) {
	a, err := VerifyApproval(tenant, authority, approval, signature)
	if err != nil {
		return nil, nil, err
	}
	settings, solution, err := profile.verify(a)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, a.Expires)
	defer cancel()
	app, err := readWithLimits(ctx, settings.Limits, original, a.Original, a.Platform)
	if err != nil {
		return nil, nil, err
	}
	previous, err := readWithLimits(ctx, settings.Limits, base, a.Base, a.Platform)
	if err != nil {
		return nil, nil, err
	}
	next, err := readWithLimits(ctx, settings.Limits, replacement, a.Replacement, a.Platform)
	if err != nil {
		return nil, nil, err
	}
	if !solution.matches(previous.inventory) || !solution.matches(app.inventory) || !a.expected(previous.inventory, next.inventory) || !reflect.DeepEqual(app.inventory.Platform, previous.inventory.Platform) {
		return nil, nil, errDrift
	}
	archive, id, layers, err := compose(ctx, app, previous, next)
	if err != nil {
		return nil, nil, err
	}
	check, err := readWithLimits(ctx, settings.Limits, archive, id, a.Platform)
	if err != nil {
		return nil, nil, err
	}
	if id == a.Original || id == a.Base || id == a.Replacement ||
		!a.expected(app.inventory, check.inventory) || !bytes.Equal(check.runtime, app.runtime) {
		return nil, nil, errDrift
	}
	review := &CandidateReview{
		Profile: a.Profile, Resolution: settings.Resolution, Schema: "krino.rebase-review/v1", State: "held", Tenant: tenant, Platform: a.Platform,
		Original: a.Original, Base: a.Base, Replacement: a.Replacement, Candidate: id,
		Archive: sum(archive), Approval: sum(approval), Key: sum(authority), ApplicationLayers: layers, Changes: a.Changes,
		Holds: []string{
			"Confirm vendor support, provenance and package integrity against an independent inventory.",
			"Test compatibility, service transactions, restart and recovery in isolation.",
			"Reassess both manifests with approved intelligence. Investigate new findings and coverage gaps.",
			"Construction grants no publication or deployment permission.",
		},
	}
	if a.Profile != "" {
		review.Schema = "krino.rebase-review/v2"
		review.originalInventory, err = projectInventory(app.inventory)
		if err != nil {
			return nil, nil, err
		}
		review.candidateInventory, err = projectInventory(check.inventory)
		if err != nil {
			return nil, nil, err
		}
		review.OriginalInventorySHA, review.CandidateInventorySHA = sum(review.originalInventory), sum(review.candidateInventory)
	}
	if solution != nil {
		review.SolverJob = solution.Job
		review.Advisories = solution.Advisories
		review.Holds = append(review.Holds, solution.Holds...)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return archive, review, nil
}

// Compare requires unique ecosystem/name identities. Block ambiguous package
// trees before building its lookup maps, including duplicates at one version.
func uniquePackages(a *asset.Asset) map[string]asset.Package {
	m := map[string]asset.Package{}
	for _, p := range a.Packages {
		k := p.Type + "/" + p.Name
		if _, ok := m[k]; ok || p.Name == "" || p.Version == "" || p.Type == "" {
			return nil
		}
		m[k] = p
	}
	return m
}

func (a Approval) expected(before, after *asset.Asset) bool {
	if !reflect.DeepEqual(before.Platform, after.Platform) || before.Platform.DistroVersion == "" {
		return false
	}
	kind := ""
	var manager verify.Manager
	switch before.Platform.Distro {
	case "ubuntu", "debian":
		kind, manager = "deb", verify.ManagerAPT
	case "alpine":
		kind, manager = "apk", verify.ManagerAPK
	case "rhel":
		kind, manager = "rpm", verify.ManagerDNF
	default:
		return false
	}
	old, newer := uniquePackages(before), uniquePackages(after)
	if old == nil || newer == nil || len(old) != len(newer) {
		return false
	}
	for key, left := range old {
		right, ok := newer[key]
		if !ok || left.Arch != right.Arch || left.Module != right.Module || left.SourceName != right.SourceName ||
			left.ManagedBy != right.ManagedBy || left.Essential != right.Essential ||
			left.Version == right.Version && left.SourceVersion != right.SourceVersion {
			return false
		}
	}
	result := Compare(before, after, nil, nil)
	if len(result.PackagesAdded)+len(result.PackagesRemoved) != 0 || !slices.Equal(result.PackagesChanged, a.Changes) {
		return false
	}
	for _, c := range a.Changes {
		pkg, ok := strings.CutPrefix(c.Name, kind+"/")
		if !ok || verify.ValidatePackage(manager, pkg, c.From) != nil || verify.ValidatePackage(manager, pkg, c.To) != nil || match.Compare(kind, c.From, c.To) >= 0 {
			return false
		}
	}
	return true
}
