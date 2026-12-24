// Package prioritize ranks findings by likelihood of exploitation and observed
// reachability rather than by CVSS.
//
// The rationale, from the practitioner complaints this project is built around:
// CVSS-driven SLAs make teams address roughly half of all findings while
// catching a minority of the ones actually exploited, and fewer than one in ten
// vulnerabilities is ever exploited at all. Ranking on CVSS alone is the single
// loudest complaint about every scanner in this space.
//
// Every score carries the arithmetic that produced it. A number a platform team
// cannot audit is a number they will stop trusting, and a scanner they do not
// trust gets muted — which is worse than no scanner, because it looks like
// coverage.
package prioritize

import (
	"fmt"
	"math"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/urgent"
)

// Weights are the relative contributions of each factor. They sum to 1.
type Weights struct {
	Exploit      float64 `json:"exploit"`
	Reachability float64 `json:"reachability"`
	Exposure     float64 `json:"exposure"`
	Impact       float64 `json:"impact"`
}

// Policy is the tunable half of prioritization. It is data so that a platform
// team can version it, review it, and diff it — the same argument as policy as
// code for configuration rules.
type Policy struct {
	// FastLane overrides the shared urgency policy. Nil selects the defaults.
	FastLane *urgent.Policy `json:"fast_lane,omitempty"`
	Weights  Weights        `json:"weights"`

	// ActThreshold and ScheduleThreshold bucket the 0..100 score.
	ActThreshold      float64 `json:"act_threshold"`
	ScheduleThreshold float64 `json:"schedule_threshold"`

	// TrustVEX consumes not_affected/fixed statements from vendors. Turning it
	// off is for audits that must see everything; leaving it on is the answer
	// to being asked to "fix" a CVE the vendor has stated does not apply.
	TrustVEX bool `json:"trust_vex"`

	// DemoteNVDOnlyDistroMatches downgrades a match on an OS-vendor package that
	// came only from NVD/CPE data, with no corroborating vendor advisory. This
	// is the backport-blindness guard: vendors have shipped version bumps whose
	// only purpose was to quiet a scanner that could not read a backported fix,
	// and the Windows equivalent is a cumulative update that supersedes a KB
	// without moving every file version.
	DemoteNVDOnlyDistroMatches bool `json:"demote_nvd_only_distro_matches"`

	// DemoteContested downgrades findings where matching engines disagreed for
	// a reason the tool could not explain. They stay visible and flagged for
	// adjudication rather than being ranked as if they were confirmed.
	DemoteContested bool `json:"demote_contested"`

	// PrivilegedMultiplier raises findings on workloads whose compromise has a
	// larger blast radius (privileged, hostPID, hostNetwork).
	PrivilegedMultiplier float64 `json:"privileged_multiplier"`
}

// DefaultPolicy is the shipped default. It is deliberately conservative about
// silencing: only consistent VEX statements can suppress outright, everything
// else is demoted to a visible-but-unranked bucket.
func DefaultPolicy() Policy {
	return Policy{
		Weights: Weights{
			Exploit:      0.35,
			Reachability: 0.25,
			Exposure:     0.20,
			Impact:       0.20,
		},
		ActThreshold:               70,
		ScheduleThreshold:          40,
		TrustVEX:                   true,
		DemoteNVDOnlyDistroMatches: true,
		DemoteContested:            true,
		PrivilegedMultiplier:       1.15,
	}
}

// Target is the deployment context a finding is scored in. It is resolved from
// the asset graph rather than read off one asset, because the asset carrying a
// finding is usually an image in a registry while the facts that matter —
// whether it is internet-facing, whether it runs privileged — belong to the
// workloads running it.
type Target struct {
	Asset    *asset.Asset
	Exposure asset.Exposure
	// Privileged is true when this asset, or anything derived from it, runs
	// privileged or shares a host namespace.
	Privileged bool
	// PrivilegedNote explains which condition applied.
	PrivilegedNote string
	// Drift marks a package that exists in a running asset but not in the image
	// it was built from.
	Drift bool
}

// TargetFor resolves the deployment context of a finding from the graph.
func TargetFor(f finding.Finding, g *asset.Graph) Target {
	t := Target{Drift: f.Drift}
	if g == nil {
		return t
	}
	t.Asset = g.ByID()[f.Asset]
	t.Exposure = g.EffectiveExposure(f.Asset)
	scope := []*asset.Asset{t.Asset}
	scope = append(scope, g.Descendants(f.Asset)...)
	for _, a := range scope {
		if a == nil || a.Workload == nil {
			continue
		}
		switch {
		case a.Workload.Privileged:
			t.Privileged, t.PrivilegedNote = true, "runs privileged: compromise reaches the node"
		case a.Workload.HostPID:
			t.Privileged, t.PrivilegedNote = true, "shares the host PID namespace"
		case a.Workload.HostNetwork:
			t.Privileged, t.PrivilegedNote = true, "shares the host network namespace"
		}
		if t.Privileged {
			break
		}
	}
	return t
}

// Score computes the ranking for one finding in one deployment context.
func Score(f finding.Finding, t Target, p Policy) finding.Score {
	if s, ok := suppress(f, p); ok {
		return s
	}

	exploit, exploitNote := exploitFactor(f.Threat)
	reach, reachNote := reachFactor(f.Reachability)
	expo, expoNote := exposureFactor(t.Exposure)
	impact, impactNote := impactFactor(f)

	factors := []finding.Factor{
		{Name: "exploit", Value: exploit, Weight: p.Weights.Exploit, Note: exploitNote},
		{Name: "reachability", Value: reach, Weight: p.Weights.Reachability, Note: reachNote},
		{Name: "exposure", Value: expo, Weight: p.Weights.Exposure, Note: expoNote},
		{Name: "impact", Value: impact, Weight: p.Weights.Impact, Note: impactNote},
	}

	var sum, wsum float64
	for _, fa := range factors {
		sum += fa.Value * fa.Weight
		wsum += fa.Weight
	}
	if wsum > 0 {
		sum /= wsum
	}
	value := sum * 100

	reasons := []string{exploitNote, reachNote, expoNote, impactNote}
	if t.Drift {
		reasons = append(reasons, "package is not in the image: it was added at runtime, so rebuilding the image will not remove it")
	}

	if mult, note := blastRadius(t, p); mult > 1 {
		value *= mult
		reasons = append(reasons, note)
	}
	value = math.Min(100, math.Max(0, value))

	action := bucket(value, p)

	// Overrides. These are policy statements, not arithmetic, so they are
	// applied after the score and always explain themselves.
	expedited := p.FastLane.Effective().HighEPSSExposed(f, t.Exposure)
	switch {
	case f.Threat.Exploited() && f.Reachability != finding.ReachabilityInstalled:
		action = finding.ActionAct
		reasons = append(reasons, "in "+f.Threat.ExploitedBy()+" and not proven unused: acting regardless of score")
	case p.DemoteNVDOnlyDistroMatches && nvdOnlyVendorManaged(f):
		if action == finding.ActionAct {
			action = finding.ActionSchedule
		}
		reasons = append(reasons, "matched only by NVD CPE data on an OS-vendor package with no vendor advisory: may be a fix the vendor shipped without a version bump, confirm before escalating")
	case p.DemoteContested && f.Consensus.NeedsAdjudication():
		if action == finding.ActionAct {
			action = finding.ActionSchedule
		}
		reasons = append(reasons, "matching engines disagree with no known cause ("+strings.Join(f.Consensus.Adjudication, "; ")+"): needs adjudication before it is treated as confirmed")
	case unfixable(f.FixState) && action != finding.ActionAct && !expedited &&
		f.Reachability == finding.ReachabilityInstalled:
		action = finding.ActionMonitor
		reasons = append(reasons, fmt.Sprintf("no fix available (%s) and no runtime use observed: continue monitoring and reassess on new evidence", f.FixState))
	}
	// Fix availability changes the response, including for a KEV override.
	if (action == finding.ActionAct || expedited) && unfixable(f.FixState) {
		reasons = append(reasons, fmt.Sprintf("no fix available (%s), assess mitigation now and retain the urgent deadline", f.FixState))
	}

	return finding.Score{
		Value:   round(value),
		Action:  action,
		Reason:  compact(reasons),
		Factors: factors,
	}
}

// suppress applies the rules that remove a finding from the working set. The caller
// must authenticate imported statements before enabling TrustVEX.
func suppress(f finding.Finding, p Policy) (finding.Score, bool) {
	if !p.TrustVEX || !f.SupportsExclusion() {
		return finding.Score{}, false
	}
	switch f.VEX.Status {
	case finding.VEXNotAffected:
		src := f.VEX.Source
		if src == "" {
			src = "vendor VEX"
		}
		if strings.HasPrefix(src, "krino") {
			// Krino's own analysis is not a vendor statement and is never
			// presented as one: the reason names it and quotes its evidence.
			return finding.Score{
				Value: 0, Action: finding.ActionSuppress, SuppressedBy: "krino/not_affected",
				Reason: []string{fmt.Sprintf("not affected (%s): %s, per %s", or(f.VEX.Justification, "no justification code"), f.VEX.Statement, src)},
			}, true
		}
		return finding.Score{
			Value:        0,
			Action:       finding.ActionSuppress,
			SuppressedBy: "vex/not_affected",
			Reason: []string{
				fmt.Sprintf("vendor states not affected (%s) per %s", or(f.VEX.Justification, "no justification code"), src),
			},
		}, true
	case finding.VEXFixed:
		return finding.Score{
			Value:        0,
			Action:       finding.ActionSuppress,
			SuppressedBy: "vex/fixed",
			Reason:       []string{fmt.Sprintf("vendor states already fixed in this build per %s", or(f.VEX.Source, "vendor VEX"))},
		}, true
	}
	return finding.Score{}, false
}

// exploitFactor maps threat intelligence onto 0..1.
//
// EPSS values are heavily skewed toward zero, so a linear mapping would flatten
// every score into noise. The log transform keeps the interesting range
// (0.001..0.5) spread out: 0.01 -> 0.34, 0.1 -> 0.50, 0.5 -> 0.85.
func exploitFactor(t finding.Threat) (float64, string) {
	if t.Exploited() {
		return 1.0, "listed in " + t.ExploitedBy() + ": known exploited in the wild"
	}
	if t.EPSS <= 0 {
		return 0.2, "no EPSS score available: treated as low-but-unknown exploitation likelihood"
	}
	v := math.Log10(1+99*t.EPSS) / 2
	v = math.Min(1, math.Max(0, v))
	return v, fmt.Sprintf("EPSS %.3f (%.1f%% chance of exploitation in 30 days)", t.EPSS, t.EPSS*100)
}

func reachFactor(r finding.Reachability) (float64, string) {
	switch r {
	case finding.ReachabilityExposed:
		return 1.0, "code is running and serves a listening socket"
	case finding.ReachabilityExecuted:
		return 0.85, "a binary from this package was executed"
	case finding.ReachabilityLoaded:
		return 0.7, "this package's code was loaded into a running process"
	case finding.ReachabilityInstalled:
		return 0.15, "installed but never used during the observed window"
	default:
		// Unobserved is scored at the midpoint, never as safe: an asset no
		// agent watches is an unknown, and demoting unknowns is how scanners
		// quietly develop blind spots.
		return 0.5, "no runtime coverage for this asset: reachability unknown"
	}
}

func exposureFactor(e asset.Exposure) (float64, string) {
	switch e {
	case asset.ExposureInternet:
		return 1.0, "workload is reachable from outside the cluster"
	case asset.ExposureCluster:
		return 0.6, "workload is reachable cluster-wide"
	case asset.ExposureLocal:
		return 0.35, "workload is reachable node-locally only"
	case asset.ExposureNone:
		return 0.15, "workload exposes no reachable port"
	default:
		return 0.5, "workload exposure unknown"
	}
}

func impactFactor(f finding.Finding) (float64, string) {
	if f.Threat.CVSSBase > 0 {
		return math.Min(1, f.Threat.CVSSBase/10), fmt.Sprintf("CVSS base %.1f", f.Threat.CVSSBase)
	}
	switch f.Severity {
	case finding.SeverityCritical:
		return 1.0, "vendor severity critical"
	case finding.SeverityHigh:
		return 0.8, "vendor severity high"
	case finding.SeverityMedium:
		return 0.5, "vendor severity medium"
	case finding.SeverityLow:
		return 0.25, "vendor severity low"
	case finding.SeverityNone:
		return 0.1, "vendor severity none"
	default:
		return 0.4, "no severity assigned"
	}
}

func blastRadius(t Target, p Policy) (float64, string) {
	if !t.Privileged || p.PrivilegedMultiplier <= 1 {
		return 1, ""
	}
	return p.PrivilegedMultiplier, "workload " + t.PrivilegedNote
}

func nvdOnlyVendorManaged(f finding.Finding) bool {
	if f.Feed != "nvd" || f.Package == nil {
		return false
	}
	switch pkgType(f) {
	case "apk", "deb", "rpm", "windows-update", "windows-component", "msi":
		return true
	}
	return false
}

func pkgType(f finding.Finding) string {
	if f.Package == nil {
		return ""
	}
	if f.Package.Type != "" {
		return f.Package.Type
	}
	if f.Package.PURL == "" {
		return ""
	}
	// purl form: pkg:rpm/redhat/openssl@3.0.7-18.el9
	s := f.Package.PURL
	const prefix = "pkg:"
	if len(s) <= len(prefix) {
		return ""
	}
	s = s[len(prefix):]
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return s[:i]
		}
	}
	return s
}

func unfixable(s finding.FixState) bool {
	switch s {
	case finding.FixStateWontFix, finding.FixStateDeferred, finding.FixStateNotFixed:
		return true
	}
	return false
}

func bucket(v float64, p Policy) finding.Action {
	switch {
	case v >= p.ActThreshold:
		return finding.ActionAct
	case v >= p.ScheduleThreshold:
		return finding.ActionSchedule
	default:
		return finding.ActionMonitor
	}
}

// Apply scores every finding in the deployment context resolved from the graph,
// returning a copy.
func Apply(findings []finding.Finding, g *asset.Graph, p Policy) []finding.Finding {
	out := make([]finding.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		s := Score(out[i], TargetFor(out[i], g), p)
		out[i].Score = &s
	}
	return out
}

func compact(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func round(v float64) float64 { return math.Round(v*10) / 10 }
