package imageaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/provenance/blobproof"
	"github.com/radmike78/scanner/pkg/report"
)

// EvidenceScope is selected by the authenticated service, never by the payload.
// Only local worker jobs are eligible. The caller checks a current registry
// mapping before signing a receipt for any remote transfer.
type EvidenceScope struct {
	Tenant   string `json:"tenant"`
	Job      string `json:"job"`
	Snapshot string `json:"snapshot_sha256"`
	Link     string `json:"registry_link,omitempty"`
}

// EngineGrant is provisioned separately from the scanner on read-only media.
type EngineGrant struct {
	EvidenceScope
	Schema    string `json:"schema"`
	Coverage  string `json:"coverage_sha256"`
	Signed    string `json:"signed_snapshot_sha256"`
	Publisher string `json:"publisher_spki_sha256,omitempty"`
	SBOM      string `json:"sbom_sha256,omitempty"`
}

func (s EvidenceScope) lineage() string {
	return "tenant=" + s.Tenant + " job=" + s.Job + " snapshot=" + s.Snapshot + " link=" + s.Link
}

type EvidenceMatch struct {
	Engine    string `json:"engine"`
	Version   string `json:"version,omitempty"`
	Status    string `json:"worker_status"`
	Signed    string `json:"producer_status"`
	Report    string `json:"report_sha256,omitempty"`
	Database  string `json:"database_sha256,omitempty"`
	Inventory string `json:"inventory_sha256,omitempty"`
	Packages  int    `json:"packages"`
	Common    int    `json:"shared_matches"`
}

type EngineReceipt struct {
	EvidenceScope
	Schema         string                  `json:"schema"`
	Subject        string                  `json:"subject"`
	Platform       string                  `json:"platform"`
	Policy         string                  `json:"worker_policy_sha256"`
	Shared         string                  `json:"shared_inventory_sha256"`
	Count          int                     `json:"shared_packages"`
	At             time.Time               `json:"captured_at"`
	Until          time.Time               `json:"expires"`
	Signed         string                  `json:"signed_snapshot_sha256"`
	Authentication *report.Authentication  `json:"coverage"`
	Publisher      *blobproof.PrivateProof `json:"publisher,omitempty"`
	Engines        []EvidenceMatch         `json:"engines"`
}

var errEvidence = errors.New("image review evidence unavailable, inconsistent or expired")

func objectPin(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// BindInventories authenticates a second, independently provisioned v2
// portfolio. No status, even a complete producer run, upgrades a local scan.
// Matching uses the exact worker report, feed, configuration and capture time.
// Operator media is bounded and inaccessible to uploads.
func BindInventories(ctx context.Context, scope EvidenceScope, p *report.Portfolio, rawGrant []byte, originals map[string][]byte, read func(string, int64) ([]byte, error), now time.Time) (*EngineReceipt, error) {
	var g EngineGrant
	if json.Unmarshal(rawGrant, &g, json.RejectUnknownMembers(true)) != nil || g.Schema != "krino.engine-grant/v1" || g.EvidenceScope != scope || scope.Job == "" || scope.Tenant == "" || !Pin.MatchString(scope.Snapshot) || !Pin.MatchString(g.Coverage) || !Pin.MatchString(g.Signed) || p == nil || p.Digest != scope.Snapshot || len(p.Coverage) == 0 || len(p.Coverage) > 4 || now.Before(p.Captured) {
		return nil, errEvidence
	}
	first := p.Coverage[0]
	manifest, ok := strings.CutPrefix(first.Asset, "sha256:")
	if !ok || !Pin.MatchString(manifest) || first.Kind != "container" {
		return nil, errEvidence
	}
	r := &EngineReceipt{Schema: "krino.engine-review/v1", EvidenceScope: scope, Subject: first.Asset, At: p.Captured, Signed: g.Signed}
	var spent int64
	get := func(name string, max int64) []byte {
		if ctx.Err() != nil || spent+max > 40<<20 {
			return nil
		}
		b, err := read(name, max)
		if err != nil || int64(len(b)) > max {
			return nil
		}
		spent += int64(len(b))
		return b
	}
	inventories := map[string][]byte{}
	source := func(snapshot, policy string) (report.ImageOriginals, error) {
		if snapshot != g.Signed || policy != g.Coverage {
			return nil, errEvidence
		}
		return func(asset, engine, kind, digest string) (io.ReadCloser, error) {
			if asset != first.Asset || !Pin.MatchString(digest) {
				return nil, errEvidence
			}
			raw := originals[digest]
			if kind == "inventory" {
				raw = get("object-"+digest, 4<<20)
			}
			if len(raw) == 0 {
				return nil, errEvidence
			}
			if kind == "inventory" {
				inventories[engine] = raw
			}
			return io.NopCloser(bytes.NewReader(raw)), nil
		}, nil
	}
	v, e := report.ReadVerifiedImagePortfolio(bytes.NewReader(get(g.Signed+".snapshot", 4<<20)), bytes.NewReader(get(g.Signed+".sig", 64)), bytes.NewReader(get(g.Coverage+".pem", 4096)), bytes.NewReader(get(g.Coverage+".coverage", 64<<10)), "", now, source)
	if e != nil || v.Authentication == nil || !v.Authentication.Originals || !v.Captured.Equal(p.Captured) || v.Totals.Assets != 1 || len(v.Coverage) != 4 {
		return nil, errEvidence
	}
	r.Authentication = v.Authentication
	r.Until = v.Authentication.ValidUntil
	byEngine := map[string]report.RunCoverage{}
	for _, c := range v.Coverage {
		if c.Asset != first.Asset || c.App != first.App || c.Kind != first.Kind {
			return nil, errEvidence
		}
		byEngine[c.Engine] = c
	}
	var shared []report.Software
	bound := 0
	for i, c := range p.Coverage {
		other, ok := byEngine[c.Engine]
		if !ok || c.Asset != first.Asset || c.App != first.App || c.Kind != first.Kind {
			return nil, errEvidence
		}
		delete(byEngine, c.Engine)
		platform, meta, ok := strings.Cut(c.Lineage, " ")
		head, expiry, _ := strings.Cut(meta, " expires=")
		until, err := time.Parse(time.RFC3339, expiry)
		mode, policy, _ := strings.Cut(head, " policy=")
		policy, inv, _ := strings.Cut(policy, " inventory=")
		inv = strings.TrimSuffix(inv, " insufficient_resources")
		if !ok || err != nil || !now.Before(until) || !Pin.MatchString(policy) || !Pin.MatchString(inv) || strings.HasSuffix(mode, " transfer=registry") != (scope.Link != "") {
			return nil, errEvidence
		}
		if until.Before(r.Until) {
			r.Until = until
		}
		if i == 0 {
			r.Platform, r.Policy, r.Shared = platform, policy, inv
			raw := originals[inv]
			if objectPin(raw) != inv || json.Unmarshal(raw, &shared) != nil || len(shared) == 0 || len(shared) > 50000 {
				return nil, errEvidence
			}
			r.Count = len(shared)
		}
		if platform != r.Platform || policy != r.Policy || inv != r.Shared {
			return nil, errEvidence
		}
		m := EvidenceMatch{Engine: c.Engine, Version: c.Version, Status: c.Status, Signed: other.Status, Report: c.SourceHash, Database: c.Feed}
		if other.Status == "complete" {
			x := other.Image
			if other.Lineage != scope.lineage() || c.Status != "partial" || c.Version != other.Version || c.SourceHash != other.SourceHash || x == nil || x.Database != c.Feed || x.Configuration != policy || x.Platform != platform || x.Manifest != first.Asset || x.Inventory == inv {
				return nil, errEvidence
			}
			items, err := report.EnginePackages(inventories[c.Engine], other)
			if err != nil {
				return nil, errEvidence
			}
			counts := map[report.Software]int{}
			for _, item := range shared {
				counts[item]++
			}
			for _, item := range items {
				if counts[item] > 0 {
					m.Common++
					counts[item]--
				}
			}
			m.Inventory = x.Inventory
			m.Packages = len(items)
			bound++
		}
		r.Engines = append(r.Engines, m)
	}
	for _, other := range byEngine {
		if other.Status != "missing" {
			return nil, errEvidence
		}
	}
	if bound == 0 || ctx.Err() != nil {
		return nil, errEvidence
	}
	if g.Publisher != "" || g.SBOM != "" {
		if scope.Link == "" || !Pin.MatchString(g.Publisher) || !Pin.MatchString(g.SBOM) {
			return nil, errEvidence
		}
		proof, e := blobproof.VerifyImageSBOM(get(manifest+".manifest", 65536), get(g.Publisher+".pem", 4096), get(g.SBOM+".dsse", 4<<20), get(g.SBOM+".cdx", 1<<20), g.Publisher)
		if e != nil || proof.Artifact != manifest || proof.SBOM != g.SBOM {
			return nil, errEvidence
		}
		r.Publisher = &proof
	}
	return r, nil
}
