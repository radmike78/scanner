// Package imageaudit contains the private contract between the local analyst
// console and the optional network-isolated software composition worker.
package imageaudit

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/report"
)

const Socket = "/audit/private/worker.sock"

var Pin = regexp.MustCompile("^[a-f0-9]{64}$")
var app = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._ /-]{0,79}$`)

type Image struct {
	Origin      registry.Origin `json:"origin,omitzero"`
	Application string          `json:"application"`
	Digest      string          `json:"digest"`
	Platform    string          `json:"platform"`
}

func (i Image) Remote() bool { return i.Origin != (registry.Origin{}) }
func (i Image) Valid() bool {
	return (!i.Remote() || i.Origin.Valid()) && app.MatchString(i.Application) && len(i.Digest) == 71 && i.Digest[:7] == "sha256:" && Pin.MatchString(i.Digest[7:]) && slices.Contains([]string{"linux/amd64", "linux/arm64", "linux/arm64/v8"}, i.Platform)
}

// FeedIdentity is an operator declaration, not proof that a scanner ran.
type FeedIdentity struct {
	Reader string    `json:"reader"`
	Digest string    `json:"sha256"`
	Issued time.Time `json:"issued"`
	Basis  string    `json:"basis,omitempty"`
}

func (f FeedIdentity) Valid(until time.Time) bool {
	return f.Reader != "" && len(f.Reader) <= 40 && Pin.MatchString(f.Digest) && !f.Issued.IsZero() && until.After(f.Issued) && until.Sub(f.Issued) <= 24*time.Hour && (f.Basis == "" || f.Basis == "synthetic" || f.Basis == "historical" || f.Basis == "evaluation")
}

type Catalog struct {
	MediaIssues map[string]string       `json:"media_issues,omitempty"`
	Identities  map[string]FeedIdentity `json:"identities,omitempty"`
	Policy      string                  `json:"policy"`
	Expires     time.Time               `json:"expires"`
	Images      []Image                 `json:"images"`
	Feeds       map[string]time.Time    `json:"feeds"`
}
type Selection struct {
	Image   Image    `json:"image"`
	Policy  string   `json:"policy"`
	Engines []string `json:"engines"`
	Mode    string   `json:"mode"`
}

func (s Selection) Valid() bool {
	_, err := report.SelectScanners(s.Engines)
	return err == nil && s.Image.Valid() && Pin.MatchString(s.Policy) && (s.Mode == "concurrent" || s.Mode == "sequential" || s.Mode == "adaptive")
}

type Run struct {
	Engine       string               `json:"engine"`
	Status       string               `json:"status"`
	Version      string               `json:"version,omitempty"`
	Feed         string               `json:"feed,omitempty"`
	Source       string               `json:"source_sha256,omitempty"`
	Lineage      string               `json:"lineage,omitempty"`
	Observations []report.Observation `json:"observations"`
}
type Event struct {
	Engine string  `json:"engine,omitempty"`
	State  string  `json:"state,omitempty"`
	Result *Result `json:"result,omitempty"`
}
type Result struct {
	// Only the private processor socket can request these trailing frames.
	// Never place original bytes in an event, report or database projection.
	Originals [][]byte  `json:"-"`
	Request   Selection `json:"request"`
	Started   time.Time `json:"started"`
	Finished  time.Time `json:"finished"`
	Expires   time.Time `json:"expires"`
	Runs      []Run     `json:"runs"`
	Inventory string    `json:"inventory_sha256"`
}

// Revalidate the entire response at the processor boundary. These bounded
// package checks cannot attest full image coverage, even on an empty match set.
func (r Result) Snapshot(s Selection, start, now time.Time) ([]byte, error) {
	invalid := errors.New("image assessment rejected")
	if !s.Valid() || s.Image != r.Request.Image || s.Policy != r.Request.Policy || s.Mode != r.Request.Mode || !slices.Equal(s.Engines, r.Request.Engines) || !Pin.MatchString(r.Inventory) || r.Started.Before(start) || r.Finished.Before(r.Started) || r.Finished.After(now) || !now.Before(r.Expires) || len(s.Engines) != len(r.Runs) {
		return nil, invalid
	}
	r.Runs = slices.Clone(r.Runs)
	source := ""
	if s.Image.Remote() {
		source = " transfer=registry"
	}
	for i, v := range r.Runs {
		r.Runs[i].Lineage = s.Image.Platform + " " + s.Mode + source + " policy=" + s.Policy + " inventory=" + r.Inventory + " expires=" + r.Expires.UTC().Format(time.RFC3339)
		if v.Engine != s.Engines[i] {
			return nil, invalid
		}
		if v.Status == "insufficient_resources" {
			// Keep the more specific reason in the durable queue. Snapshots
			// use the existing unavailable status and carry the reason.
			r.Runs[i].Status = "unavailable"
			r.Runs[i].Lineage = strings.Replace(r.Runs[i].Lineage, " expires=", " insufficient_resources expires=", 1)
		}
		switch v.Status {
		case "partial":
			if !Pin.MatchString(v.Source) || !Pin.MatchString(v.Feed) || v.Version == "" || v.Observations == nil {
				return nil, invalid
			}
		case "insufficient_resources", "stale", "unavailable", "failed", "cancelled", "unsupported", "timed_out":
			if len(v.Observations) > 0 || v.Source != "" {
				return nil, invalid
			}
		default:
			return nil, invalid
		}
	}
	type obj = map[string]any
	raw, err := json.Marshal(obj{"schema": "krino.snapshot/v1", "captured_at": r.Finished, "assets": []obj{{"id": s.Image.Digest, "application": s.Image.Application, "kind": "container", "expected": s.Engines, "runs": r.Runs}}}, json.Deterministic(true))
	if err != nil || len(raw) > 4<<20 {
		return nil, invalid
	}
	p, err := report.ReadPortfolio(bytes.NewReader(raw), false, "")
	if err != nil || len(p.Findings) > 2000 || len(p.Coverage) != len(s.Engines) {
		return nil, invalid
	}
	return raw, nil
}
