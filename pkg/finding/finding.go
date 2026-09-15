// Package finding defines vulnerability and policy findings, the VEX/fix-state
// vocabulary used to justify silencing them, and the runtime evidence attached
// to them by correlation.
//
// The design constraint throughout: every finding must be able to explain, in
// machine-readable terms, why it is or is not being shown to a human. "We found
// more" is a losing pitch; "here is what to ignore, and here is our work" is
// the product.
package finding

import "time"

// Category separates the three engines that share this shell.
type Category string

const (
	CategoryVulnerability Category = "vulnerability"
	CategoryConfiguration Category = "configuration"
	CategorySecret        Category = "secret"
	CategoryRuntime       Category = "runtime"
	CategorySupplyChain   Category = "supply_chain" // malicious package, EOL component
)

// Severity is the vendor/feed-assigned qualitative rating. It is recorded but
// deliberately not the ranking key.
type Severity string

const (
	SeverityUnknown  Severity = "unknown"
	SeverityNone     Severity = "none"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// FixState describes whether an upgrade path exists. "won't fix" and "under
// investigation" are different answers and collapsing them is a documented
// complaint about existing tools, so they stay distinct here.
type FixState string

const (
	FixStateUnknown       FixState = "unknown"
	FixStateFixed         FixState = "fixed"          // a fixed version exists
	FixStateNotFixed      FixState = "not_fixed"      // vendor acknowledges, no fix yet
	FixStateWontFix       FixState = "wont_fix"       // vendor will not fix
	FixStateDeferred      FixState = "fix_deferred"   // Red Hat fix_deferred
	FixStateUnderAnalysis FixState = "under_analysis" // vendor still assessing
)

// VEXStatus is the CSAF/OpenVEX status for this product-vulnerability pair.
// Red Hat publishes these for UBI/RHEL/OpenShift, which is the direct answer to
// backport blindness on the platforms this scanner targets.
type VEXStatus string

const (
	VEXUnset              VEXStatus = ""
	VEXNotAffected        VEXStatus = "not_affected"
	VEXAffected           VEXStatus = "affected"
	VEXFixed              VEXStatus = "fixed"
	VEXUnderInvestigation VEXStatus = "under_investigation"
)

// VEX is a statement about this finding, with its provenance. A silenced
// finding without a Justification and a Source is not acceptable output.
type VEX struct {
	Status VEXStatus `json:"status"`
	// Justification is the CSAF justification code, e.g.
	// vulnerable_code_not_present, inline_mitigations_already_exist.
	Justification string `json:"justification,omitempty"`
	Statement     string `json:"statement,omitempty"`
	// Source is the document this came from: the Red Hat CSAF URL, a local
	// OpenVEX file, an operator override.
	Source   string    `json:"source,omitempty"`
	IssuedAt time.Time `json:"issued_at,omitempty"`
}

// PackageRef points at the component a finding is about.
type PackageRef struct {
	AssetID   string `json:"asset_id"`
	PackageID string `json:"package_id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	// Type is the package type (rpm, deb, apk, npm, windows-update, msi, ...).
	// Windows components have no standard purl type, so the type travels
	// explicitly rather than being parsed back out of a purl.
	Type string `json:"type,omitempty"`
	PURL string `json:"purl,omitempty"`
}

// Threat is the exploitation-likelihood data used for ranking. It is detection
// metadata, never a detection source.
type Threat struct {
	// EPSS is the 0..1 probability of exploitation in the next 30 days.
	EPSS float64 `json:"epss,omitempty"`
	// KEV marks presence in the CISA Known Exploited Vulnerabilities catalog.
	KEV      bool      `json:"kev,omitempty"`
	KEVDueAt time.Time `json:"kev_due_at,omitempty"`
	// CVSSBase is recorded for reporting and for impact weighting only.
	CVSSBase   float64 `json:"cvss_base,omitempty"`
	CVSSVector string  `json:"cvss_vector,omitempty"`
}

// EvidenceKind is how a component was observed at runtime.
type EvidenceKind string

const (
	// EvidenceExecuted: a binary belonging to the package was executed.
	EvidenceExecuted EvidenceKind = "executed"
	// EvidenceLoaded: a shared object belonging to the package was mapped into
	// a running process.
	EvidenceLoaded EvidenceKind = "loaded"
	// EvidenceOpened: a file belonging to the package was read.
	EvidenceOpened EvidenceKind = "opened"
	// EvidenceListening: a process holding the package's code is bound to a
	// listening socket.
	EvidenceListening EvidenceKind = "listening"
	// EvidenceEgress: a process holding the package's code opened an outbound
	// connection.
	EvidenceEgress EvidenceKind = "egress"
)

// Evidence is one runtime observation tied back to a package.
type Evidence struct {
	Kind      EvidenceKind `json:"kind"`
	Path      string       `json:"path,omitempty"`
	Process   string       `json:"process,omitempty"`
	Port      int          `json:"port,omitempty"`
	Peer      string       `json:"peer,omitempty"`
	FirstSeen time.Time    `json:"first_seen"`
	LastSeen  time.Time    `json:"last_seen"`
	Count     int          `json:"count,omitempty"`
	// AgentID and Node say which agent saw it, for audit and for spotting a
	// single misbehaving node.
	AgentID string `json:"agent_id,omitempty"`
	Node    string `json:"node,omitempty"`
}

// Reachability is the correlated verdict: was this code actually running?
type Reachability string

const (
	// ReachabilityUnobserved means no agent has reported on this asset yet.
	// It is not the same as "not reached" and must never be scored as if it
	// were — an unmonitored asset is an unknown, not a safe one.
	ReachabilityUnobserved Reachability = "unobserved"
	// ReachabilityInstalled means the agent observed the asset but never this
	// package's files.
	ReachabilityInstalled Reachability = "installed_only"
	// ReachabilityLoaded means the package's code was loaded or opened.
	ReachabilityLoaded Reachability = "loaded"
	// ReachabilityExecuted means a binary from the package ran.
	ReachabilityExecuted Reachability = "executed"
	// ReachabilityExposed means running code from this package also serves a
	// listening socket.
	ReachabilityExposed Reachability = "network_exposed"
)

// Finding is one issue on one asset.
type Finding struct {
	ID       string   `json:"id"` // deterministic: see Key()
	Category Category `json:"category"`
	// RuleID is the vulnerability ID (CVE-..., GHSA-...) or the policy rule ID.
	RuleID      string `json:"rule_id"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`

	Asset   string      `json:"asset_id"`
	Package *PackageRef `json:"package,omitempty"`

	Severity Severity `json:"severity"`
	Threat   Threat   `json:"threat,omitempty"`

	FixState     FixState `json:"fix_state,omitempty"`
	FixedVersion string   `json:"fixed_version,omitempty"`
	VEX          *VEX     `json:"vex,omitempty"`

	// Feed is the advisory source that produced the match: redhat-csaf,
	// alpine-secdb, osv, nvd. Recorded because NVD-only matches on distro
	// packages are the classic false positive and are scored down accordingly.
	Feed string `json:"feed,omitempty"`

	Reachability Reachability `json:"reachability,omitempty"`
	Evidence     []Evidence   `json:"evidence,omitempty"`

	// Drift marks a finding on a package that exists in a running asset but not
	// in the image behind it. Drift findings have no image-rebuild remediation,
	// which changes the advice as well as the ranking.
	Drift bool `json:"drift,omitempty"`

	// Consensus records which matching engines reported this finding and how
	// any disagreement between them was adjudicated.
	Consensus *Consensus `json:"consensus,omitempty"`

	// Score is filled in by the prioritization engine.
	Score *Score `json:"score,omitempty"`

	FirstSeen time.Time `json:"first_seen,omitempty"`
	LastSeen  time.Time `json:"last_seen,omitempty"`
}

// Key is the stable identity of a finding across scans.
func (f Finding) Key() string {
	pkg := ""
	if f.Package != nil {
		pkg = f.Package.PackageID
	}
	return f.Asset + "|" + f.RuleID + "|" + pkg
}

// Action is the bucket a finding lands in after scoring.
type Action string

const (
	ActionAct      Action = "act_now"
	ActionSchedule Action = "schedule"
	ActionMonitor  Action = "monitor"
	ActionSuppress Action = "suppressed"
)

// Score is the prioritization verdict plus the arithmetic behind it. Reason
// is rendered to users verbatim; a score a human cannot audit is a score they
// will stop trusting.
type Score struct {
	Value  float64  `json:"value"` // 0..100
	Action Action   `json:"action"`
	Reason []string `json:"reason"`
	// Factors are the weighted components that produced Value.
	Factors []Factor `json:"factors,omitempty"`
	// SuppressedBy names the rule that silenced the finding, if any.
	SuppressedBy string `json:"suppressed_by,omitempty"`
}

// Consensus is the multi-engine agreement record. Tier values are defined by
// the consensus package; the type lives here so a finding can carry its own
// confidence without importing the reconciler.
type Consensus struct {
	Tier         string   `json:"tier"`
	Engines      []string `json:"engines"`
	Missing      []string `json:"missing,omitempty"`
	Adjudication []string `json:"adjudication,omitempty"`
	LagSuspected bool     `json:"lag_suspected,omitempty"`
}

// NeedsAdjudication reports whether engines disagreed for a reason the tool
// could not explain. Only these should reach a human as a disagreement.
func (c *Consensus) NeedsAdjudication() bool {
	return c != nil && c.Tier == "contested"
}

// Factor is one weighted input to a score.
type Factor struct {
	Name   string  `json:"name"`
	Value  float64 `json:"value"`  // 0..1
	Weight float64 `json:"weight"` // 0..1, weights sum to 1
	Note   string  `json:"note,omitempty"`
}
