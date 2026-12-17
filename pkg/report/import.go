package report

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// Result exchange is deliberately separate from snapshot authentication.
// Each report is embedded data, never a filename, URL or command.
type resultDocument struct {
	Schema   string        `json:"schema"`
	Captured time.Time     `json:"captured_at"`
	Assets   []resultAsset `json:"assets"`
}
type resultAsset struct {
	InventoryAt time.Time         `json:"inventory_at,omitzero"`
	Documents   map[string][]byte `json:"documents,omitempty"`
	Requires    []string          `json:"review_after,omitempty"`
	ID          string            `json:"id"`
	App         string            `json:"application"`
	Components  []component       `json:"components"`
	Runs        []resultRun       `json:"runs"`
}
type component struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	ClairID string `json:"clair_id,omitempty"`
}
type resultRun struct {
	importedAt time.Time
	Engine     string         `json:"engine"`
	Version    string         `json:"version,omitempty"`
	Feed       string         `json:"feed,omitempty"`
	Lineage    string         `json:"lineage,omitempty"`
	Status     string         `json:"status"`
	Report     jsontext.Value `json:"report,omitempty"`
}

type coordinate struct{ kind, name, version string }
type componentIndex struct {
	byID    map[string]component
	byCoord map[coordinate]component
	byClair map[string]component
}

func indexComponents(items []component) (componentIndex, error) {
	idx := componentIndex{map[string]component{}, map[coordinate]component{}, map[string]component{}}
	for _, c := range items {
		key := coordinate{c.Type, c.Name, c.Version}
		if !label(c.ID) || !label(c.Name) || !label(c.Version) || !engineName.MatchString(c.Type) || idx.byID[c.ID].ID != "" || idx.byCoord[key].ID != "" {
			return componentIndex{}, errors.New("invalid or ambiguous component identity")
		}
		idx.byID[c.ID], idx.byCoord[key] = c, c
		if c.ClairID != "" {
			if !label(c.ClairID) || idx.byClair[c.ClairID].ID != "" {
				return componentIndex{}, errors.New("invalid or ambiguous Clair package identity")
			}
			idx.byClair[c.ClairID] = c
		}
	}
	return idx, nil
}

// ResultScope is supplied by the operator, never inferred from report contents.
// Its zero value preserves the four-engine default. It has no authority over
// signed coverage policies or independent qualification.
type ResultScope struct{ engines []string }

func (s ResultScope) expected() []string {
	if len(s.engines) == 0 {
		return []string{"krino", "trivy", "grype", "clair"}
	}
	return s.engines
}

// SelectScanners validates a nonempty set and orders it consistently across imports.
func SelectScanners(names []string) (ResultScope, error) {
	var scope ResultScope
	all := scope.expected()
	if len(names) > 0 && len(names) <= len(all) {
		for _, engine := range all {
			if slices.Contains(names, engine) {
				scope.engines = append(scope.engines, engine)
			}
		}
		if len(scope.engines) == len(names) {
			return scope, nil
		}
	}
	return ResultScope{}, errors.New("select one or more distinct scanners from krino,trivy,grype,clair")
}

// ImportResults converts bounded local saved reports to an unsigned snapshot.
// Return the number of missing or incomplete runs. Do not emit a partial
// document when a later run fails validation.
func ImportResults(input io.Reader, output io.Writer) (int, error) {
	return ResultScope{}.ImportResults(input, output)
}

// ImportResults rejects out-of-scope reports instead of discarding evidence.
// Missing and incomplete selected engines remain visible as coverage gaps.
func (scope ResultScope) ImportResults(input io.Reader, output io.Writer) (int, error) {
	return scope.ImportScheduled(input, output, nil)
}

// ImportScheduled allows a bounded platform worker to schedule the existing
// independent decoders. The scheduler must join all parsers before returning.
func (scope ResultScope) ImportScheduled(input io.Reader, output io.Writer, schedule func([]string, func(int) error) error) (int, error) {
	raw, err := boundedRead(input, maxSnapshotBytes)
	var doc resultDocument
	if err != nil || checkComplexity(raw) != nil || json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)) != nil || doc.Schema != "krino.results/v1" || len(doc.Assets) == 0 || len(doc.Assets) > 1000 {
		return 0, errors.New("expected bounded krino.results/v1 JSON")
	}
	s := snapshot{Schema: "krino.snapshot/v1", Captured: doc.Captured}
	total, gaps := 0, 0
	for i, a := range doc.Assets {
		if !strings.HasPrefix(a.ID, "sha256:") || !sourceHash.MatchString(a.ID[7:]) || a.ID[7:] == strings.Repeat("0", 64) || len(a.Documents) == 0 && (len(a.Components) == 0 || a.Runs == nil) || len(a.Documents) > 9 {
			return 0, fmt.Errorf("invalid manifest, inventory or runs at asset %d", i)
		}
		w := workload{Requires: a.Requires, ID: a.ID, Kind: "container", App: a.App, Expected: scope.expected()}
		if err := a.expandFiles(&w, doc.Captured); err != nil {
			return 0, fmt.Errorf("asset %d: %w", i, err)
		}
		if !a.InventoryAt.IsZero() && w.Kind != "software_artifact" {
			return 0, invalidExternal
		}
		if len(a.Runs) > len(w.Expected) {
			return 0, errors.New("too many reports for one image")
		}
		idx, err := indexComponents(a.Components)
		if err != nil {
			return 0, fmt.Errorf("asset %d: %w", i, err)
		}
		gaps += len(w.Expected)
		names := make([]string, len(a.Runs))
		items := make([]run, len(a.Runs))
		for j, r := range a.Runs {
			if !slices.Contains(w.Expected, r.Engine) || slices.Contains(names[:j], r.Engine) {
				return 0, fmt.Errorf("asset %d run %d outside selected scanner scope or repeated", i, j)
			}
			names[j] = r.Engine
		}
		parse := func(j int) error {
			item, err := idx.normalize(a.ID, a.Runs[j], maxObservations-total)
			if err != nil {
				return fmt.Errorf("asset %d run %d: %w", i, j, err)
			}
			items[j] = item
			return nil
		}
		if schedule != nil {
			if err := schedule(names, parse); err != nil {
				return 0, err
			}
		} else {
			for j := range names {
				if err := parse(j); err != nil {
					return 0, err
				}
			}
		}
		for _, item := range items {
			if item.Status == "complete" {
				gaps--
			}
			total += len(item.Observations)
			if total > maxObservations {
				return 0, errors.New("too many observations")
			}
			w.Runs = append(w.Runs, item)
		}
		s.Assets = append(s.Assets, w)
	}
	if err := s.validate(); err != nil {
		return 0, err
	}
	if _, err := s.reviewOrder(); err != nil {
		return 0, err
	}
	data, err := json.Marshal(s, json.Deterministic(true))
	if err != nil || len(data) > maxSnapshotBytes || checkComplexity(data) != nil {
		return 0, errors.New("normalized snapshot exceeds size or complexity limit")
	}
	n, err := output.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return gaps, err
}

func (idx componentIndex) normalize(id string, src resultRun, remaining int) (run, error) {
	r := run{Engine: src.Engine, Version: src.Version, Feed: src.Feed, Lineage: src.Lineage, Status: src.Status}
	if src.Report == nil {
		if src.Status == "complete" {
			return run{}, errors.New("complete run has no report")
		}
		return r, nil
	}
	if src.Report.Kind() != '{' || src.Status == "unavailable" || src.Status == "unsupported" || src.Status == "not_selected" {
		return run{}, errors.New("unexpected report for this status")
	}
	r.SourceHash = fmt.Sprintf("%x", sha256.Sum256(src.Report))
	var err error
	switch src.Engine {
	case "krino":
		var body struct {
			Asset        string        `json:"asset"`
			Observations []Observation `json:"observations"`
		}
		if json.Unmarshal(src.Report, &body, json.RejectUnknownMembers(true)) != nil || body.Asset != id || body.Observations == nil {
			return run{}, errors.New("invalid native observations or manifest mismatch")
		}
		for _, o := range body.Observations {
			c, ok := idx.byID[o.Component]
			if !ok || o.Installed != c.Version {
				return run{}, errors.New("unmapped native component")
			}
		}
		r.Observations = body.Observations
	case "trivy", "grype":
		r.Observations, err = idx.vendor(id, src, r.SourceHash)
	case "clair":
		r.Observations, err = idx.clair(id, src.Report, remaining)
	default:
		return run{}, errors.New("unsupported results engine")
	}
	return r, err
}

func proposed(c component, fix string) string {
	if fix == "" {
		return ""
	}
	return fmt.Sprintf("Review %s package %s at %s", c.Type, c.Name, fix)
}
