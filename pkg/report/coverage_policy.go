package report

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Authentication describes the verified input, never the correctness of
// individual claims. Gaps are counted before any application filtering.
type Authentication struct {
	Originals    bool      `json:"originals_verified,omitempty"`
	KeyDigest    string    `json:"producer_key_sha256"`
	PolicyDigest string    `json:"policy_sha256"`
	Checked      time.Time `json:"checked_at"`
	ValidUntil   time.Time `json:"valid_until"`
	Gaps         int       `json:"policy_incomplete_runs"`
}

// ImageEvidence is the independently expected scope of one image run.
// Each engine owns its own inventory. Feed validity must enclose the
// entire coverage policy window, including any delayed replay.
type ImageEvidence struct {
	Grype         GrypeSnapshot `json:"grype_snapshot,omitzero"`
	Manifest      string        `json:"manifest"`
	Platform      string        `json:"platform"`
	Inventory     string        `json:"inventory_sha256"`
	Packages      int           `json:"package_count"`
	Configuration string        `json:"configuration_sha256"`
	Database      string        `json:"database_sha256"`
	Issued        time.Time     `json:"database_issued_at"`
	Expires       time.Time     `json:"database_expires_at"`
}

// Compare database validity by instant. Offset spelling and the verifier's
// local timezone must not change an otherwise identical signed scope.
func (x ImageEvidence) matches(y ImageEvidence) bool {
	x.Issued, x.Expires = x.Issued.UTC(), x.Expires.UTC()
	y.Issued, y.Expires = y.Issued.UTC(), y.Expires.UTC()
	return x == y
}

var imagePlatform = regexp.MustCompile(`^linux/[a-z0-9_]{1,32}(/[a-z0-9_]{1,32})?$`)

func imageHash(hash string) bool {
	return sourceHash.MatchString(hash) && hash != strings.Repeat("0", 64)
}

func (c *coveragePolicy) imageScope(a requiredAsset) bool {
	if c.Schema == "krino.coverage/v1" {
		for _, e := range a.Engines {
			if e.Image != nil {
				return false
			}
		}
		return true
	}
	if c.Schema != "krino.coverage/v2" || (a.Kind != "container" && a.Kind != "oci_image" && a.Kind != "container_image") || len(a.Engines) != 4 {
		return false
	}
	id, ok := strings.CutPrefix(a.ID, "sha256:")
	if !ok || !imageHash(id) {
		return false
	}
	var platform string
	for _, e := range a.Engines {
		switch e.Engine {
		case "krino", "trivy", "grype", "clair":
		default:
			return false
		}
		x := e.Image
		if x == nil || x.Grype.DatabaseBudget(e.Engine, e.Version, x.Database, x.Issued, x.Expires) == 0 || x.Manifest != a.ID || !imagePlatform.MatchString(x.Platform) || (platform != "" && platform != x.Platform) ||
			x.Packages <= 0 || !imageHash(x.Inventory) || !imageHash(x.Configuration) || !imageHash(x.Database) ||
			x.Issued.IsZero() || x.Issued.After(c.From) || x.Expires.Before(c.Expires) || e.Lineage == "" {
			return false
		}
		platform = x.Platform
	}
	// Engine uniqueness is checked by reconcile.
	return true
}

type requiredEngine struct {
	Image   *ImageEvidence `json:"image,omitempty"`
	Engine  string         `json:"engine"`
	Version string         `json:"version"`
	Feed    string         `json:"feed"`
	Lineage string         `json:"lineage,omitempty"`
}

type requiredAsset struct {
	ID      string           `json:"id"`
	Kind    string           `json:"kind"`
	App     string           `json:"application"`
	Engines []requiredEngine `json:"engines"`
}

type coveragePolicy struct {
	Schema    string          `json:"schema"`
	KeyDigest string          `json:"producer_key_sha256"`
	From      time.Time       `json:"valid_from"`
	Expires   time.Time       `json:"expires_at"`
	MaxAge    int64           `json:"max_age_seconds"`
	Assets    []requiredAsset `json:"assets"`
}

// ReadVerifiedPortfolio verifies an offline snapshot against an independently
// protected policy. No policy, key or expected coverage comes from the payload.
func ReadVerifiedPortfolio(input, signature, key, policy io.Reader, app string, now time.Time) (*Portfolio, error) {
	raw, fingerprint, err := authenticate(input, signature, key, maxSnapshotBytes)
	if err != nil {
		return nil, err
	}
	return checkedPortfolio(raw, fingerprint, policy, app, now, nil)
}

// ReadVerifiedImagePortfolio requires original report and inventory bytes
// across the entire signed policy, even for a filtered application report.
// The callback receives the authenticated snapshot and policy SHA-256 values.
func ReadVerifiedImagePortfolio(input, signature, key, policy io.Reader, app string, now time.Time, open func(snapshot, policy string) (ImageOriginals, error)) (*Portfolio, error) {
	if open == nil {
		return nil, invalidOriginal
	}
	raw, fingerprint, err := authenticate(input, signature, key, maxSnapshotBytes)
	if err != nil {
		return nil, err
	}
	return checkedPortfolio(raw, fingerprint, policy, app, now, open)
}

func checkedPortfolio(raw []byte, fingerprint string, policy io.Reader, app string, now time.Time, open func(string, string) (ImageOriginals, error)) (*Portfolio, error) {
	data, err := boundedRead(policy, maxSnapshotBytes)
	if err != nil {
		return nil, err
	}
	var c coveragePolicy
	if checkComplexity(data) != nil || json.Unmarshal(data, &c, json.RejectUnknownMembers(true)) != nil ||
		c.KeyDigest != fingerprint || len(c.Assets) == 0 || len(c.Assets) > 1000 {
		return nil, errors.New("invalid coverage policy or untrusted producer")
	}
	s, digest, err := decodeSnapshot(raw, false)
	if err != nil {
		return nil, err
	}
	if now.IsZero() || c.From.IsZero() || c.Expires.UTC().Year() > 9999 || s.Captured.Before(c.From) ||
		s.Captured.After(now) || !now.Before(c.Expires) || c.MaxAge <= 0 || c.MaxAge > (1<<63-1)/int64(time.Second) {
		return nil, errors.New("invalid policy window or snapshot capture time")
	}
	until := s.Captured.Add(time.Duration(c.MaxAge) * time.Second)
	if c.Expires.Before(until) {
		until = c.Expires
	}
	if !now.Before(until) {
		return nil, errors.New("snapshot has expired")
	}
	gaps, err := c.reconcile(s)
	if err != nil {
		return nil, err
	}
	s.imagePolicy = c.Schema == "krino.coverage/v2"
	p, err := buildPortfolio(s, digest, app)
	if err != nil {
		return nil, err
	}
	policyHash := fmt.Sprintf("%x", sha256.Sum256(data))
	if open != nil {
		if !s.imagePolicy {
			return nil, errors.New("image evidence requires coverage v2")
		}
		originals, err := open(digest, policyHash)
		if err != nil || originals == nil {
			return nil, invalidOriginal
		}
		if err := originals.check(s); err != nil {
			return nil, err
		}
	}
	p.Authentication = &Authentication{KeyDigest: fingerprint, PolicyDigest: policyHash, Originals: open != nil, Checked: now.UTC(), ValidUntil: until.UTC(), Gaps: gaps}
	return p, nil
}

// Rebuild the denominator from the inventory. An omitted asset or engine
// contributes missing coverage even when every delivered run was complete.
func (c *coveragePolicy) reconcile(s *snapshot) (int, error) {
	input := make(map[string]workload, len(s.Assets))
	for _, a := range s.Assets {
		input[a.ID] = a
	}
	assets := make([]workload, 0, len(c.Assets))
	seen := map[string]bool{}
	gaps := 0
	for i, a := range c.Assets {
		if !c.imageScope(a) || seen[a.ID] || !label(a.ID) || !label(a.Kind) || !label(a.App) || len(a.Engines) == 0 || len(a.Engines) > 16 {
			return 0, fmt.Errorf("invalid policy asset at index %d", i)
		}
		seen[a.ID] = true
		got, ok := input[a.ID]
		if got.Inventory != nil {
			return 0, errors.New("local inventory cannot satisfy scanner policy")
		}
		if ok && (got.App != a.App || got.Kind != a.Kind) {
			return 0, errors.New("asset metadata differs from policy")
		}
		delete(input, a.ID)
		scoped := workload{Maintenance: got.Maintenance, ID: a.ID, Kind: a.Kind, App: a.App, Posture: got.Posture, Configuration: got.Configuration, Requires: got.Requires, Runs: got.Runs}
		engines := map[string]requiredEngine{}
		for _, e := range a.Engines {
			if _, dup := engines[e.Engine]; dup || !engineName.MatchString(e.Engine) || !label(e.Version) || !label(e.Feed) || (e.Lineage != "" && !label(e.Lineage)) {
				return 0, fmt.Errorf("invalid engine in policy asset at index %d", i)
			}
			scoped.Expected = append(scoped.Expected, e.Engine)
			engines[e.Engine] = e
		}
		for _, name := range got.Expected {
			if _, ok := engines[name]; !ok {
				return 0, errors.New("unexpected engine outside coverage policy")
			}
		}
		gaps += len(engines)
		for _, r := range got.Runs {
			e := engines[r.Engine]
			// An unavailable engine may omit its image proof, never a finding.
			if e.Image != nil && (r.Status == "complete" || len(r.Observations) > 0) && (r.Image == nil || !imageHash(r.SourceHash) || r.Version != e.Version || r.Feed != e.Feed || r.Lineage != e.Lineage) {
				return 0, errors.New("missing image evidence or engine identity")
			}
			if r.Image != nil && (e.Image == nil || !r.Image.matches(*e.Image)) {
				return 0, errors.New("image evidence outside approved scope")
			}
			if r.Status == "complete" {
				if r.Version != e.Version || r.Feed != e.Feed || r.Lineage != e.Lineage {
					return 0, fmt.Errorf("completed run differs from approved version, feed or lineage at policy asset %d", i)
				}
				gaps--
			}
		}
		assets = append(assets, scoped)
	}
	if len(input) > 0 {
		return 0, errors.New("snapshot contains asset outside coverage policy")
	}
	s.Assets = assets
	return gaps, nil
}

// CoverageWindow validates an administrator-protected policy before switching
// scheduled intake to a new set of producers, feeds and required workloads.
// A matching signature on each delivered assessment is checked separately.
func CoverageWindow(raw []byte, now time.Time) (time.Time, time.Time, error) {
	var c coveragePolicy
	if len(raw) > maxSnapshotBytes || checkComplexity(raw) != nil || json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil ||
		len(c.Assets) < 1 || len(c.Assets) > 1000 || len(c.KeyDigest) != 64 ||
		c.From.IsZero() || now.Before(c.From) || !now.Before(c.Expires) || c.Expires.UTC().Year() > 9999 ||
		c.MaxAge <= 0 || c.MaxAge > (1<<63-1)/int64(time.Second) {
		return time.Time{}, time.Time{}, errors.New("invalid or inactive coverage policy")
	}
	for _, ch := range c.KeyDigest {
		if !(ch >= 'a' && ch <= 'f' || ch >= '0' && ch <= '9') {
			return time.Time{}, time.Time{}, errors.New("invalid producer key digest")
		}
	}
	if _, err := c.reconcile(&snapshot{}); err != nil {
		return time.Time{}, time.Time{}, err
	}
	return c.From, c.Expires, nil
}
