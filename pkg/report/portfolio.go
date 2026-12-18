package report

import (
	"cmp"
	"errors"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/radmike78/scanner/pkg/brief"
)

const counting = "Vulnerability observations only. An instance is one reported advisory on one installed component of one asset, including disputed or suppressed claims. Proposals are estimates. Agreement does not establish correctness. Absence does not establish remediation."

type Portfolio struct {
	workerUntil    *time.Time
	Glossary       []brief.Consequence     `json:"glossary,omitempty"`
	Research       *Research               `json:"public_research,omitempty"`
	ResearchNotice string                  `json:"research_notice,omitempty"`
	Workload       *WorkloadEvidence       `json:"workload_context,omitempty"`
	ContextNotice  string                  `json:"context_notice,omitempty"`
	Software       *SoftwareProof          `json:"software_review,omitempty"`
	Imports        []ImportedEvidence      `json:"imported_evidence,omitempty"`
	Campaigns      []Campaign              `json:"campaigns,omitempty"`
	Maintenance    map[string]*Maintenance `json:"maintenance,omitempty"`
	Inventories    []PackageInventory      `json:"package_inventories,omitempty"`
	Practices      *Practices              `json:"practices,omitempty"`
	technology     string
	targets        map[string]practiceTarget
	Checks         []Check         `json:"workload_checks,omitempty"`
	Shared         []SharedChange  `json:"shared_changes,omitempty"`
	Order          []ReviewStep    `json:"review_order,omitempty"`
	ScopedOrder    bool            `json:"review_order_withheld,omitempty"`
	Authentication *Authentication `json:"snapshot_authentication,omitempty"`
	Review         *Review         `json:"signed_review,omitempty"`
	Schema         string          `json:"schema"`
	Scope          string          `json:"application_filter,omitempty"`
	Counting       string          `json:"counting"`
	Digest         string          `json:"snapshot_sha256"`
	Captured       time.Time       `json:"captured_at"`
	Totals         Counts          `json:"totals"`
	Overlap        OverlapCounts   `json:"overlap"`
	Coverage       []RunCoverage   `json:"coverage"`
	Actions        []Proposal      `json:"proposals"`
	Findings       []Instance      `json:"instances"`
	History        *Changes        `json:"comparison,omitempty"`
}

type Counts struct {
	Assets       int `json:"assets"`
	Gaps         int `json:"incomplete_runs"`
	Observations int `json:"observations"`
	Advisories   int `json:"distinct_advisories"`
	Instances    int `json:"instances"`
	Conflicts    int `json:"conflicting_proposals"`
}

type RunCoverage struct {
	Image        *ImageEvidence `json:"image,omitempty"`
	SourceHash   string         `json:"source_sha256,omitempty"`
	Asset        string         `json:"asset"`
	Kind         string         `json:"kind"`
	App          string         `json:"application"`
	Engine       string         `json:"engine"`
	Version      string         `json:"version,omitempty"`
	Feed         string         `json:"feed,omitempty"`
	Lineage      string         `json:"lineage,omitempty"`
	Status       string         `json:"status"`
	Observations int            `json:"observations"`
}

type Evidence struct {
	Package        *PackageScope `json:"package_scope,omitempty"`
	Context        *RiskContext  `json:"context,omitempty"`
	SourceAdvisory string        `json:"source_advisory,omitempty"`
	Status         string        `json:"run_status"`
	Impact         string        `json:"impact,omitempty"`
	Priority       string        `json:"priority,omitempty"`
	Rationale      string        `json:"rationale,omitempty"`
	Engine         string        `json:"engine"`
	Ordinal        int           `json:"ordinal"`
	Proposal       string        `json:"proposal,omitempty"`
	Severity       string        `json:"severity,omitempty"`
	Disposition    string        `json:"disposition,omitempty"`
	EPSS           *float64      `json:"epss,omitempty"`
}

// Identity uses structural equality. Delimiters in package IDs are data.
type Identity struct {
	App       string `json:"application"`
	Asset     string `json:"asset"`
	Kind      string `json:"kind"`
	Advisory  string `json:"advisory"`
	Component string `json:"component"`
	Installed string `json:"installed"`
}

type Instance struct {
	Response        *Response     `json:"response,omitempty"`
	Package         *PackageScope `json:"package_scope,omitempty"`
	Intelligence    Intelligence  `json:"intelligence"`
	WorkloadSignals []string      `json:"workload_signals,omitempty"`
	Risk            Priority      `json:"review_priority"`
	Decision        *Decision     `json:"signed_decision,omitempty"`
	Identity
	Overlap  Overlap    `json:"overlap"`
	Engines  []string   `json:"reporting_engines"`
	Evidence []Evidence `json:"evidence"`
	Conflict bool       `json:"conflicting_proposals"`
	Proposal string     `json:"proposal,omitempty"`
}

type Proposal struct {
	App        string   `json:"application"`
	Change     string   `json:"change"`
	Advisories []string `json:"advisories"`
	Instances  int      `json:"instances"`
	Assets     int      `json:"assets"`
}

type Changes struct {
	Practices              []PracticeDelta `json:"practice_changes,omitempty"`
	PreviousAuthentication *Authentication `json:"previous_authentication,omitempty"`
	Digest                 string          `json:"previous_sha256"`
	Captured               time.Time       `json:"previous_capture"`
	Previous               Counts          `json:"previous_totals"`
	Added                  []Identity      `json:"newly_observed"`
	Absent                 []Identity      `json:"no_longer_observed"`
	Retained               int             `json:"still_observed"`
}

// ReadPortfolio validates the whole input before filtering. The filter is a
// presentation option and cannot serve as an authorization boundary.
func ReadPortfolio(input io.Reader, native bool, app string) (*Portfolio, error) {
	s, digest, err := readSnapshot(input, native)
	if err != nil {
		return nil, err
	}
	return buildPortfolio(s, digest, app)
}

func buildPortfolio(s *snapshot, digest, app string) (*Portfolio, error) {
	if !s.imagePolicy {
		for _, a := range s.Assets {
			for _, r := range a.Runs {
				if r.Image != nil {
					return nil, errors.New("image evidence requires an authenticated v2 coverage policy")
				}
			}
		}
	}
	p := &Portfolio{Schema: "krino.report/v1", Scope: app, Counting: counting, Digest: digest, Captured: s.Captured.UTC()}
	checks, err := s.assess(app)
	if err != nil {
		return nil, err
	}
	p.Checks = checks
	p.targets = map[string]practiceTarget{}
	for _, a := range s.Assets {
		t, e := target(a)
		if e != nil {
			return nil, e
		}
		if app == "" || a.App == app {
			p.targets[a.ID] = t
		}
	}
	if s.Technology != "" {
		if !engineName.MatchString(s.Technology) || !slices.ContainsFunc(s.Assets, func(a workload) bool { return a.Kind == s.Technology }) {
			return nil, invalidPractice
		}
		p.technology = s.Technology
	}
	p.Practices, err = p.evaluatePractices(catalog(), s.Profile)
	if err != nil {
		return nil, err
	}
	signals := map[string][]string{}
	for _, c := range checks {
		if c.Status == "review" && (c.Topic == "Host access" || c.Topic == "Network exposure" || c.Topic == "RBAC" || c.Topic == "Public inference" || c.Topic == "Inference authentication") {
			signals[c.Asset] = append(signals[c.Asset], c.Topic)
		}
	}
	groups := map[Identity][]Evidence{}
	scopes := map[string]map[string]run{}
	distinct := map[string]bool{}
	for _, a := range s.Assets {
		if app != "" && app != a.App {
			continue
		}
		if a.Maintenance != nil {
			if p.Maintenance == nil {
				p.Maintenance = map[string]*Maintenance{}
			}
			p.Maintenance[a.ID] = a.Maintenance
		}
		p.Totals.Assets++
		if a.Imported != nil {
			p.Imports = append(p.Imports, *a.Imported)
		}
		if a.Inventory != nil {
			p.Inventories = append(p.Inventories, *a.Inventory)
		}
		runs := map[string]run{}
		scopes[a.ID] = runs
		for _, r := range a.Runs {
			runs[r.Engine] = r
		}
		for _, engine := range a.Expected {
			r, found := runs[engine]
			if !found {
				r.Status = "missing"
				runs[engine] = r
			}
			if r.Status != "complete" {
				p.Totals.Gaps++
			}
			p.Coverage = append(p.Coverage, RunCoverage{Image: r.Image, SourceHash: r.SourceHash, Asset: a.ID, Kind: a.Kind, App: a.App, Engine: engine, Version: r.Version, Feed: r.Feed, Lineage: r.Lineage, Status: r.Status, Observations: len(r.Observations)})
			for i, o := range r.Observations {
				key := Identity{a.App, a.ID, a.Kind, o.Advisory, o.Component, o.Installed}
				distinct[o.Advisory] = true
				p.Totals.Observations++
				ordinal := o.ordinal
				if ordinal == 0 {
					ordinal = i + 1
				}
				groups[key] = append(groups[key], Evidence{Package: o.Package, Context: o.Context, SourceAdvisory: o.SourceAdvisory, Engine: engine, Status: r.Status, Ordinal: ordinal, Proposal: o.Proposal, Severity: o.Severity, EPSS: o.EPSS, Disposition: o.Disposition, Impact: o.Impact, Priority: o.Priority, Rationale: o.Rationale})
			}
		}
	}
	if p.Totals.Assets == 0 {
		return nil, errors.New("no assets in application scope")
	}
	p.Totals.Advisories = len(distinct)
	p.Totals.Instances = len(groups)
	p.Findings = make([]Instance, 0, len(groups))
	slices.SortFunc(p.Coverage, func(a, b RunCoverage) int {
		return cmp.Or(cmp.Compare(a.App, b.App), cmp.Compare(a.Asset, b.Asset), cmp.Compare(a.Engine, b.Engine))
	})
	for _, key := range slices.SortedFunc(maps.Keys(groups), compareIdentity) {
		f := Instance{WorkloadSignals: signals[key.Asset], Identity: key, Evidence: groups[key]}
		f.Package = f.Evidence[0].Package
		engines, proposals := map[string]bool{}, map[string]bool{}
		review := false
		for _, e := range f.Evidence {
			if e.Disposition != "" && e.Disposition != "affected" {
				review = true
			}
			if f.Package != nil && (e.Package == nil || *e.Package != *f.Package) {
				f.Package = nil
			}
			engines[e.Engine] = true
			if e.Proposal != "" {
				proposals[e.Proposal] = true
			}
		}
		f.Engines = slices.Sorted(maps.Keys(engines))
		slices.SortStableFunc(f.Evidence, func(a, b Evidence) int { return cmp.Compare(a.Engine, b.Engine) })
		if len(proposals) > 1 {
			f.Conflict = true
			p.Totals.Conflicts++
		} else if !review {
			for proposal := range proposals {
				f.Proposal = proposal
			}
		}
		f.Overlap = p.Overlap.record(f, scopes[key.Asset])
		f.Risk = Rank(f)
		f.Intelligence = investigate(f)
		p.Findings = append(p.Findings, f)
	}
	p.Actions = groupProposals(p.Findings)
	p.Shared = sharedChanges(p.Findings)
	order, err := s.reviewOrder()
	if err != nil {
		return nil, err
	}
	if app == "" {
		p.Order = order
	} else {
		p.ScopedOrder = len(order) > 0
	}
	p.buildCampaigns()
	return p, nil
}

func compareIdentity(a, b Identity) int {
	return cmp.Or(cmp.Compare(a.App, b.App), cmp.Compare(a.Asset, b.Asset), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Advisory, b.Advisory), cmp.Compare(a.Component, b.Component), cmp.Compare(a.Installed, b.Installed))
}

func groupProposals(findings []Instance) []Proposal {
	type key struct{ app, change string }
	type group struct {
		assets, advisories map[string]bool
		count              int
	}
	groups := map[key]*group{}
	for _, f := range findings {
		if f.Intelligence.Incident || f.Proposal == "" {
			continue
		}
		k := key{f.App, f.Proposal}
		g := groups[k]
		if g == nil {
			g = &group{assets: map[string]bool{}, advisories: map[string]bool{}}
			groups[k] = g
		}
		g.assets[f.Asset] = true
		g.advisories[f.Advisory] = true
		g.count++
	}
	out := make([]Proposal, 0, len(groups))
	for k, g := range groups {
		out = append(out, Proposal{k.app, k.change, slices.Sorted(maps.Keys(g.advisories)), g.count, len(g.assets)})
	}
	slices.SortFunc(out, func(a, b Proposal) int {
		return cmp.Or(cmp.Compare(b.Instances, a.Instances), cmp.Compare(a.App, b.App), cmp.Compare(a.Change, b.Change))
	})
	return out
}

// Compare tracks changes in recorded observations only. A run may disappear,
// become stale or fail without the underlying workload having changed.
func (p *Portfolio) Compare(previous *Portfolio) error {
	if previous == nil || previous.Scope != p.Scope || !previous.Captured.Before(p.Captured) {
		return errors.New("comparison requires an earlier snapshot with the same filter")
	}
	if (p.Authentication == nil) != (previous.Authentication == nil) || (p.Authentication != nil && p.Authentication.PolicyDigest != previous.Authentication.PolicyDigest) {
		return errors.New("comparison requires matching authentication and coverage policy")
	}
	delta := &Changes{PreviousAuthentication: previous.Authentication, Digest: previous.Digest, Captured: previous.Captured, Previous: previous.Totals}
	seen := map[Identity]bool{}
	for _, f := range previous.Findings {
		seen[f.Identity] = true
	}
	for _, f := range p.Findings {
		if seen[f.Identity] {
			delta.Retained++
			delete(seen, f.Identity)
		} else {
			delta.Added = append(delta.Added, f.Identity)
		}
	}
	delta.Absent = slices.SortedFunc(maps.Keys(seen), compareIdentity)
	delta.Practices = practiceChanges(previous.Practices, p.Practices)
	p.History = delta
	return nil
}
