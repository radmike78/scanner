package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/finding"
)

// Snapshot is an offline exchange format. Every scanner claim is scoped to an
// asset and a declared run. Nothing in the document is executed or fetched.
type snapshot struct {
	imagePolicy bool
	Technology  string      `json:"practice_technology,omitempty"`
	Profile     []string    `json:"assessment_profile,omitempty"`
	Falco       *falcoProof `json:"falco_proof,omitempty"`
	Schema      string      `json:"schema"`
	Captured    time.Time   `json:"captured_at"`
	Assets      []workload  `json:"assets"`
}

type workload struct {
	Imported      *ImportedEvidence `json:"imported_evidence,omitempty"`
	Maintenance   *Maintenance      `json:"maintenance,omitempty"`
	Inventory     *PackageInventory `json:"package_inventory,omitempty"`
	Configuration *Configuration    `json:"configuration,omitempty"`
	Posture       *Posture          `json:"posture,omitempty"`
	Requires      []string          `json:"review_after,omitempty"`
	ID            string            `json:"id"`
	Kind          string            `json:"kind"`
	App           string            `json:"application"`
	Expected      []string          `json:"expected"`
	Runs          []run             `json:"runs"`
}

type run struct {
	Image        *ImageEvidence `json:"image,omitempty"`
	SourceHash   string         `json:"source_sha256,omitempty"`
	Engine       string         `json:"engine"`
	Version      string         `json:"version,omitempty"`
	Feed         string         `json:"feed,omitempty"`
	Lineage      string         `json:"lineage,omitempty"`
	Status       string         `json:"status"`
	Observations []Observation  `json:"observations"`
}

// Observation records one claim. A component ID must distinguish installations
// at different locations. A missing proposal conveys no opinion about a fix.
type Observation struct {
	Package        *PackageScope `json:"package_scope,omitempty"`
	Context        *RiskContext  `json:"context,omitempty"`
	SourceAdvisory string        `json:"source_advisory,omitempty"`
	Advisory       string        `json:"advisory"`
	Component      string        `json:"component"`
	Installed      string        `json:"installed"`
	Proposal       string        `json:"proposal,omitempty"`
	Severity       string        `json:"severity,omitempty"`
	Disposition    string        `json:"disposition,omitempty"`
	Impact         string        `json:"impact,omitempty"`
	Priority       string        `json:"priority,omitempty"`
	Rationale      string        `json:"rationale,omitempty"`
	ordinal        int
	EPSS           *float64 `json:"epss,omitempty"`
}

const maxSnapshotBytes = 4 << 20
const maxObservations = 10000

// Bound the token count before typed decoding. A byte limit alone still allows
// millions of small elements to expand into large typed slices.
func readSnapshot(r io.Reader, native bool) (*snapshot, string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxSnapshotBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(raw) > maxSnapshotBytes {
		return nil, "", errors.New("report input exceeds 4 MiB")
	}
	return decodeSnapshot(raw, native)
}

func checkComplexity(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	for n := 0; ; n++ {
		_, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || n >= 200000 || dec.StackDepth() > 32 {
			return errors.New("invalid JSON or report complexity limit exceeded")
		}
	}
	return nil
}

func decodeSnapshot(raw []byte, native bool) (*snapshot, string, error) {
	if err := checkComplexity(raw); err != nil {
		return nil, "", err
	}
	var s snapshot
	if native {
		b, err := bundle.Read(bytes.NewReader(raw))
		if err != nil || !jsontext.Value(raw).IsValid() {
			return nil, "", errors.New("invalid Krino bundle")
		}
		s, err = fromBundle(b)
		if err != nil {
			return nil, "", err
		}
	} else if err := json.Unmarshal(raw, &s, json.RejectUnknownMembers(true)); err != nil {
		// Raw decoder diagnostics can include untrusted values and credentials.
		return nil, "", errors.New("invalid snapshot fields, types or timestamp")
	}
	if err := s.validate(); err != nil {
		return nil, "", err
	}
	return &s, fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

var sourceHash = regexp.MustCompile(`^[a-f0-9]{64}$`)
var engineName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func label(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func (s *snapshot) validate() error {
	if s.Schema != "krino.snapshot/v1" || s.Captured.IsZero() || s.Captured.UTC().Year() < 1 || s.Captured.UTC().Year() > 9999 || len(s.Assets) == 0 || len(s.Assets) > 1000 {
		return errors.New("expected krino.snapshot/v1 with capture time and 1–1000 assets")
	}
	ids := map[string]bool{}
	total := 0
	for i, a := range s.Assets {
		if !a.Imported.valid(a, s.Captured) || a.Inventory != nil && !a.Inventory.valid(a) {
			return errors.New("invalid inventory projection")
		}
		if !a.Maintenance.valid() || !label(a.ID) || ids[a.ID] || !label(a.Kind) || !label(a.App) || len(a.Expected) == 0 || len(a.Expected) > 16 {
			return fmt.Errorf("invalid asset, duplicate ID or missing engine scope at asset %d", i)
		}
		ids[a.ID] = true
		expected := map[string]bool{}
		for _, name := range a.Expected {
			if !engineName.MatchString(name) || expected[name] {
				return fmt.Errorf("invalid or duplicate expected engine at asset %d", i)
			}
			expected[name] = true
		}
		for j, r := range a.Runs {
			if (r.SourceHash != "" && !sourceHash.MatchString(r.SourceHash)) || !expected[r.Engine] || (r.Version != "" && !label(r.Version)) || (r.Feed != "" && !label(r.Feed)) || (r.Lineage != "" && !label(r.Lineage)) {
				return fmt.Errorf("invalid metadata, duplicate or unexpected engine at asset %d run %d", i, j)
			}
			delete(expected, r.Engine)
			switch r.Status {
			case "complete":
				if r.Observations == nil || r.Version == "" || r.Feed == "" {
					return fmt.Errorf("complete run requires an observation list, version and feed revision at asset %d run %d", i, j)
				}
			case "partial", "stale", "failed", "timed_out", "cancelled", "unknown":
			case "unavailable", "unsupported", "not_selected":
				if len(r.Observations) > 0 {
					return errors.New("unexecuted run cannot supply observations")
				}
			default:
				return fmt.Errorf("unknown coverage status at asset %d run %d", i, j)
			}
			total += len(r.Observations)
			if total > maxObservations {
				return errors.New("too many observations")
			}
			for k, o := range r.Observations {
				if !o.Package.valid() {
					return errors.New("invalid package scope")
				}
				if o.Context != nil && (!o.Context.valid() || !o.Context.Advisory.valid(s.Captured)) {
					return errors.New("invalid observation risk context")
				}
				if (o.Impact != "" && !label(o.Impact)) || ((o.Priority != "" || o.Rationale != "") && (!label(o.Priority) || !label(o.Rationale))) {
					return fmt.Errorf("invalid impact or unexplained priority at asset %d run %d observation %d", i, j, k)
				}
				switch o.Disposition {
				case "", "affected", "not_affected", "fixed", "under_investigation", "suppressed", "unknown":
				default:
					return fmt.Errorf("unknown disposition at asset %d run %d observation %d", i, j, k)
				}
				if (o.SourceAdvisory != "" && !label(o.SourceAdvisory)) || !label(o.Advisory) || !label(o.Component) || !label(o.Installed) || (o.Proposal != "" && !label(o.Proposal)) || (o.Severity != "" && !label(o.Severity)) || (o.EPSS != nil && (*o.EPSS < 0 || *o.EPSS > 1)) {
					return fmt.Errorf("invalid observation at asset %d run %d observation %d", i, j, k)
				}
			}
		}
	}
	return nil
}

// Bundles have no run manifest. Preserve that uncertainty even when inventory
// has no known gaps. Never export raw descriptions, credentials or event data.
func fromBundle(b *bundle.Bundle) (snapshot, error) {
	s := snapshot{Schema: "krino.snapshot/v1"}
	index := map[string]int{}
	for i, a := range b.Graph.Assets {
		app := a.Labels["application"]
		if app == "" {
			app = "unassigned"
		}
		status := "unknown"
		if a.Partial || len(a.Gaps) > 0 {
			status = "partial"
		}
		if a.CollectedAt.After(s.Captured) {
			s.Captured = a.CollectedAt
		}
		index[a.ID] = i
		s.Assets = append(s.Assets, workload{Posture: nativePosture(a), ID: a.ID, Kind: string(a.Kind), App: app, Expected: []string{"krino-bundle"}, Runs: []run{{Engine: "krino-bundle", Status: status}}})
	}
	for i, f := range b.Findings {
		if f.Category != finding.CategoryVulnerability {
			continue
		}
		idx, ok := index[f.Asset]
		if !ok || f.Package == nil || f.Package.PackageID == "" || (f.Package.AssetID != "" && f.Package.AssetID != f.Asset) {
			return snapshot{}, fmt.Errorf("unmapped vulnerability in bundle at finding %d", i)
		}
		o := Observation{Advisory: f.RuleID, Component: f.Package.PackageID, Installed: f.Package.Version, Severity: string(f.Severity)}
		o.ordinal = i + 1
		if f.VEX != nil {
			o.Disposition = string(f.VEX.Status)
		} else if f.Score != nil && f.Score.Action == finding.ActionSuppress {
			o.Disposition = "suppressed"
		}
		ctx := RiskContext{Runtime: string(f.Reachability)}
		if f.Threat.KEV {
			ctx.KEV = "listed"
		}
		if f.Threat.CVSSBase > 0 {
			ctx.CVSS = &f.Threat.CVSSBase
		}
		if ctx != (RiskContext{}) {
			o.Context = &ctx
		}
		if f.Threat.EPSS != 0 {
			o.EPSS = &f.Threat.EPSS
		}
		if f.FixState == finding.FixStateFixed && f.FixedVersion != "" && f.Package.Name != "" && f.Package.Type != "" {
			o.Proposal = fmt.Sprintf("Review %s package %s at %s", f.Package.Type, f.Package.Name, f.FixedVersion)
		}
		r := &s.Assets[idx].Runs[0]
		r.Observations = append(r.Observations, o)
	}
	return s, nil
}

// BundleSnapshot projects a native bundle without treating inventory as a
// completed scan. Only normalized observations and posture enter the workspace.
func BundleSnapshot(input io.Reader) ([]byte, error) {
	s, _, err := readSnapshot(input, true)
	if err != nil {
		return nil, err
	}
	return encodeEnriched(s)
}
