// Package vex emits VEX documents rather than only consuming them.
//
// Every scanner in this category reads VEX. Almost none help you publish it,
// and publishing is now an obligation rather than a courtesy: under the EU
// Cyber Resilience Act, vulnerability-reporting duties came into force on
// 11 September 2026, and machine-readable exploitability statements are how a
// manufacturer tells downstream users which of the CVEs in its SBOM actually
// matter. Anyone shipping a container image to a customer is in scope.
//
// What makes the output here defensible is the evidence behind it. A
// not_affected statement asserting that vulnerable code is not in the execute
// path is a claim most vendors make from a code review and a hope; this one is
// made from an agent that watched the workload for a stated window and never
// saw the code load. The window and the coverage travel with the statement.
//
// The honesty rules are the same as everywhere else in this repository, and
// they matter more here because these statements go to other people:
//
//   - No not_affected claim is ever made from an unobserved asset or a lossy
//     observation window. Absence of evidence is not evidence of absence, and
//     publishing it as though it were would be a false statement to a customer.
//   - A vendor's own statement is passed through as a reference, never
//     relabelled as this author's own analysis.
//   - Findings with no defensible status are emitted as affected, with the
//     remediation as the action statement, rather than quietly omitted.
package vex

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
)

// Context is the OpenVEX context URI this document conforms to.
const Context = "https://openvex.dev/ns/v0.2.0"

// Status is an OpenVEX status label.
type Status string

const (
	StatusNotAffected        Status = "not_affected"
	StatusAffected           Status = "affected"
	StatusFixed              Status = "fixed"
	StatusUnderInvestigation Status = "under_investigation"
)

// Justification is an OpenVEX justification label. Only these five are valid,
// and a not_affected statement without one is not a usable statement.
type Justification string

const (
	JustComponentNotPresent      Justification = "component_not_present"
	JustVulnerableCodeNotPresent Justification = "vulnerable_code_not_present"
	JustNotInExecutePath         Justification = "vulnerable_code_not_in_execute_path"
	JustCannotBeControlled       Justification = "vulnerable_code_cannot_be_controlled_by_adversary"
	JustInlineMitigations        Justification = "inline_mitigations_already_exist"
)

// Document is an OpenVEX document.
type Document struct {
	Context    string      `json:"@context"`
	ID         string      `json:"@id"`
	Author     string      `json:"author"`
	Timestamp  time.Time   `json:"timestamp"`
	Version    int         `json:"version"`
	Tooling    string      `json:"tooling,omitempty"`
	Statements []Statement `json:"statements"`
}

// Statement is one product-vulnerability assertion.
type Statement struct {
	Vulnerability Vulnerability `json:"vulnerability"`
	Products      []Product     `json:"products"`
	Status        Status        `json:"status"`
	Justification Justification `json:"justification,omitempty"`
	// ImpactStatement explains a not_affected status in prose. This is where
	// the observation window goes, so a reader can judge the claim instead of
	// taking it on trust.
	ImpactStatement string `json:"impact_statement,omitempty"`
	// ActionStatement is required by OpenVEX for affected status: what the
	// downstream user should do.
	ActionStatement string    `json:"action_statement,omitempty"`
	Timestamp       time.Time `json:"timestamp,omitempty"`
}

// Vulnerability identifies the CVE.
type Vulnerability struct {
	Name string `json:"name"`
}

// Product identifies what the statement is about, by purl or image digest.
type Product struct {
	ID string `json:"@id"`
}

// Options configure emission.
type Options struct {
	// Inventory lets the emitter recheck a plan-derived kernel exclusion.
	Inventory *asset.Graph
	// Author is the entity making these statements. Under the CRA this is the
	// manufacturer, and it is required: an unattributed VEX document is not
	// evidence of anything.
	Author string
	// ProductID is the purl or digest of the product being spoken for.
	ProductID string
	// DocumentID uniquely identifies this document.
	DocumentID string
	// Now is the document timestamp.
	Now time.Time
	// MinObservation is how long an asset must have been watched, cleanly,
	// before a not-in-execute-path claim may be published. Publishing that
	// claim on a thin window would be the most damaging thing this tool could
	// do, because it travels to other people's risk decisions.
	MinObservation time.Duration
}

// DefaultMinObservation is deliberately longer than the window used for
// internal demotion. Telling your own team "nothing loaded this in 24 hours" is
// a triage decision they can revisit; telling a customer is a published claim.
const DefaultMinObservation = 30 * 24 * time.Hour

// Emit builds a VEX document from scored findings and the coverage behind them.
func Emit(findings []finding.Finding, cov map[string]correlate.Coverage, opt Options) (*Document, error) {
	if opt.Author == "" {
		return nil, fmt.Errorf("author is required: an unattributed VEX document asserts nothing")
	}
	if opt.ProductID == "" {
		return nil, fmt.Errorf("product id is required")
	}
	if opt.MinObservation < 0 {
		return nil, fmt.Errorf("negative observation window")
	}
	if opt.MinObservation == 0 {
		opt.MinObservation = DefaultMinObservation
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now().UTC()
	}
	doc := &Document{
		Context:   Context,
		ID:        opt.DocumentID,
		Author:    opt.Author,
		Timestamp: opt.Now,
		Version:   1,
		Tooling:   "krino",
	}
	if doc.ID == "" {
		doc.ID = fmt.Sprintf("https://openvex.dev/docs/krino/%d", opt.Now.Unix())
	}

	for _, f := range findings {
		st, ok := statement(f, cov[f.Asset], opt)
		if !ok {
			continue
		}
		doc.Statements = append(doc.Statements, st)
	}
	sort.SliceStable(doc.Statements, func(i, j int) bool {
		return doc.Statements[i].Vulnerability.Name < doc.Statements[j].Vulnerability.Name
	})
	return doc, nil
}

func statement(f finding.Finding, cov correlate.Coverage, opt Options) (Statement, bool) {
	if f.RuleID == "" || f.Category != finding.CategoryVulnerability {
		return Statement{}, false
	}
	st := Statement{
		Vulnerability: Vulnerability{Name: f.RuleID},
		Products:      []Product{{ID: productID(f, opt)}},
		Timestamp:     opt.Now,
	}

	// 1a. Krino's own analysis, with the evidence it rests on: the program's
	// function table, or the fact that a container never runs kernel code.
	// These are claims Krino makes and can defend, so they are stated as
	// its own, with the evidence quoted.
	valid := f.SupportsExclusion()
	if f.VEX != nil && f.VEX.Source == "krino plan" && opt.Inventory != nil {
		raw := f
		raw.VEX = nil
		v := brief.Build(raw, opt.Inventory, brief.Options{}).NotAffected
		valid = v != nil && *v == *f.VEX
	}
	if valid && f.VEX.Status == finding.VEXNotAffected && strings.HasPrefix(f.VEX.Source, "krino") {
		st.Status = StatusNotAffected
		st.Justification = Justification(f.VEX.Justification)
		st.ImpactStatement = strings.TrimSuffix(f.VEX.Statement, ".") + ". Established by " + f.VEX.Source + "."
		return st, true
	}

	// 1b. The vendor already answered. Pass it through as a reference; never
	// relabel someone else's analysis as our own.
	if valid && f.VEX.Status == finding.VEXNotAffected {
		st.Status = StatusNotAffected
		st.Justification = Justification(f.VEX.Justification)
		st.ImpactStatement = fmt.Sprintf("Upstream vendor states this build is not affected%s. Statement relayed, not independently verified.",
			suffix(f.VEX.Source, ", per "))
		return st, true
	}
	if valid && f.VEX.Status == finding.VEXFixed {
		st.Status = StatusFixed
		st.ImpactStatement = fmt.Sprintf("Upstream vendor states the fix is present in this build%s.", suffix(f.VEX.Source, ", per "))
		return st, true
	}

	// 2. Our own defensible claim: the component is present, and an agent
	// watched it long enough, cleanly enough, to say the code never ran.
	if f.VEX == nil && f.Asset != "" && cov.AssetID == f.Asset && !cov.WindowStart.IsZero() && !cov.WindowEnd.After(opt.Now) && f.Reachability == finding.ReachabilityInstalled && publishableCoverage(cov, opt.MinObservation) {
		st.Status = StatusNotAffected
		st.Justification = JustNotInExecutePath
		st.ImpactStatement = fmt.Sprintf(
			"Runtime instrumentation observed this workload for %.0f days with no dropped events and never recorded this component's code being loaded or executed. "+
				"The component is present in the image; its code is not in the execute path of this product as shipped.",
			cov.Duration().Hours()/24)
		return st, true
	}

	// 3. Everything else is affected, and says what to do about it. Omitting it
	// would be the dishonest option: a downstream reader would take silence as
	// an answer.
	st.Status = StatusAffected
	st.ActionStatement = action(f)
	return st, true
}

// publishableCoverage is the gate on every claim this tool makes about other
// people's risk. Unobserved is not safe, a lossy window proves nothing, and a
// short window has not seen the rare paths.
func publishableCoverage(cov correlate.Coverage, min time.Duration) bool {
	return cov.Observed && !cov.Lossy && !cov.LearnMode && cov.Duration() >= min
}

func action(f finding.Finding) string {
	switch {
	case f.FixedVersion != "" && f.Package != nil:
		return fmt.Sprintf("Upgrade %s to %s.", f.Package.Name, f.FixedVersion)
	case f.FixState == finding.FixStateWontFix:
		return "No upstream fix is planned. Apply compensating controls or accept the risk explicitly."
	case f.FixedVersion != "":
		return fmt.Sprintf("Upgrade the affected component to %s.", f.FixedVersion)
	default:
		return "Awaiting an upstream fix; monitor the vendor advisory."
	}
}

func productID(f finding.Finding, opt Options) string {
	if f.Package != nil && f.Package.PURL != "" {
		return f.Package.PURL
	}
	return opt.ProductID
}

// Write renders the document as JSON.
func (d *Document) Write(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// Counts summarises a document by status, for a report line.
func (d *Document) Counts() map[Status]int {
	out := map[Status]int{}
	for _, s := range d.Statements {
		out[s.Status]++
	}
	return out
}

func suffix(s, prefix string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}
