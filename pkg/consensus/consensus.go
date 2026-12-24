// Package consensus reconciles findings from more than one matching engine.
//
// Running several scanners and showing the union of their results makes the
// volume problem worse: it ships twenty percent more findings and calls it a
// feature. Scanner disagreement is real and measured — independent comparisons
// find Trivy and Grype produce non-equivalent CVE sets for the same image, each
// catching things the other misses — but the useful product of that
// disagreement is a confidence signal, not a second list.
//
// So agreement is the output here. Findings every engine reports are confident
// and can be routed automatically. Findings one engine reports alone are
// adjudicated: where the disagreement has a known cause (a CPE match on a
// distro package the vendor has already stated is backport-patched, or one feed
// simply getting the advisory first) the engine explains it and resolves it.
// Only genuinely unexplained disagreements reach a human.
package consensus

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

// Tier is how much agreement a finding has.
type Tier string

const (
	// TierConfirmed: every engine that scanned the asset reported it.
	TierConfirmed Tier = "confirmed"
	// TierMajority: more than one engine, but not all of them.
	TierMajority Tier = "majority"
	// TierContested: exactly one engine reported it and the disagreement is
	// unexplained. This is the only tier that needs a human.
	TierContested Tier = "contested"
	// TierResolved: engines disagreed, but the cause is known and explained.
	TierResolved Tier = "resolved"
)

// Report is the agreement record attached to a merged finding.
type Report struct {
	Tier         Tier     `json:"tier"`
	Engines      []string `json:"engines"`
	Missing      []string `json:"missing,omitempty"`
	Adjudication []string `json:"adjudication,omitempty"`
	// LagSuspected marks a disagreement the engine believes is feed timing
	// rather than substance. Most gaps are timing, and showing humans a
	// four-day database lag as a disagreement is exactly the noise this package
	// exists to remove.
	LagSuspected bool `json:"lag_suspected,omitempty"`
}

// EngineFinding is one engine's view of one issue.
type EngineFinding struct {
	Engine  string          `json:"engine"`
	Finding finding.Finding `json:"finding"`
	// FirstSeen is when this engine's feed first carried the advisory. Feed
	// timestamps are what separate real disagreement from lag.
	FirstSeen time.Time `json:"first_seen,omitempty"`
}

// EngineProfile describes what an engine's data can and cannot see. This is the
// adjudication knowledge: wrapping other people's matchers means inheriting
// their blind spots, and those blind spots are documented and stable.
type EngineProfile struct {
	Name string `json:"name"`
	// ConsumesVendorVEX is true when the engine reads vendor VEX/CSAF and so
	// will correctly stay silent on a backport-patched distro package.
	ConsumesVendorVEX bool `json:"consumes_vendor_vex"`
	// Ecosystems the engine covers well, by package type (rpm, deb, apk, npm,
	// golang, python, java). An engine that does not cover an ecosystem is not
	// disagreeing when it stays silent about it.
	Ecosystems []string `json:"ecosystems,omitempty"`

	// Notes records how this engine matches, which is what makes its agreement
	// or silence informative rather than redundant.
	Notes string `json:"notes,omitempty"`
}

// DefaultEngines is the shipped engine set. They are deliberately not
// interchangeable: engines that match the same way agree for the same reasons,
// and agreement between two copies of the same logic is not evidence.
func DefaultEngines() []EngineProfile {
	return []EngineProfile{
		{
			Name:              "grype",
			ConsumesVendorVEX: true,
			Ecosystems:        []string{"rpm", "deb", "apk", "npm", "pypi", "python", "golang", "maven", "java", "nuget", "gem"},
			Notes:             "package-name and CPE matching over grype-db; broad ecosystem coverage, historically inclusive on distro packages",
		},
		{
			Name:              "trivy",
			ConsumesVendorVEX: true,
			Ecosystems:        []string{"rpm", "deb", "apk", "npm", "pypi", "python", "golang", "maven", "java", "nuget", "gem", "composer"},
			Notes:             "trivy-db with vendor advisory precedence; its inclusive default over-flags exactly the backport cases vendor VEX resolves",
		},
		{
			Name:              "clair",
			ConsumesVendorVEX: true,
			Ecosystems:        []string{"rpm", "deb", "apk", "npm", "pypi", "python", "golang", "maven", "java", "nuget", "gem"},
			Notes: "claircore libindex/libvuln; matches RHEL through repository-to-CPE mapping rather than package names, " +
				"so it disagrees with the others for structural reasons rather than feed-timing ones — which is what makes it worth running on OpenShift",
		},
		{
			Name:              "govulncheck",
			ConsumesVendorVEX: false,
			Ecosystems:        []string{"golang"},
			Notes:             "symbol-level reachability against the Go vulndb: when it stays silent on a Go module, that is a reachability statement, not a coverage gap",
		},
		{
			Name:              "osv-scanner",
			ConsumesVendorVEX: false,
			Ecosystems:        []string{"npm", "pypi", "python", "golang", "maven", "java", "nuget", "gem", "composer", "crates"},
			Notes:             "straight OSV.dev matching; useful as an independent read on language ecosystems",
		},
	}
}

func (p EngineProfile) covers(pkgType string) bool {
	if len(p.Ecosystems) == 0 {
		return true
	}
	for _, e := range p.Ecosystems {
		if e == pkgType {
			return true
		}
	}
	return false
}

// LagWindow is how far apart two engines' feed timestamps may be before their
// disagreement is treated as substantive rather than as one feed being late.
const LagWindow = 7 * 24 * time.Hour

// Merge reconciles per-engine findings into one list. Engines lists every
// engine that ran, which is what makes silence meaningful: an engine that did
// not run is not an engine that disagreed.
func Merge(in []EngineFinding, engines []EngineProfile) []finding.Finding {
	byKey := map[string][]EngineFinding{}
	var order []string
	for _, ef := range in {
		k := ef.Finding.Key()
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], ef)
	}

	out := make([]finding.Finding, 0, len(order))
	for _, k := range order {
		group := byKey[k]
		merged := merge(group)
		merged.Consensus = adjudicate(group, engines, merged)
		out = append(out, merged)
	}
	return out
}

// merge picks the most informative view of a finding. Vendor data wins over
// CPE data, a known fix state wins over an unknown one, and threat intelligence
// is unioned — engines differ in what they enrich with.
func merge(group []EngineFinding) finding.Finding {
	// The base record is the best-sourced one: a vendor advisory knows things a
	// CPE match cannot. Everything else is unioned onto it, because engines
	// enrich differently and dropping an engine's fix version or EPSS score
	// would make the merged view worse than either input.
	best := group[0].Finding
	for _, ef := range group[1:] {
		if rankFeed(ef.Finding.Feed) > rankFeed(best.Feed) {
			best = ef.Finding
		}
	}
	for _, ef := range group {
		f := ef.Finding
		if best.FixedVersion == "" && f.FixedVersion != "" {
			best.FixedVersion = f.FixedVersion
		}
		if (best.FixState == "" || best.FixState == finding.FixStateUnknown) && f.FixState != "" {
			best.FixState = f.FixState
		}
		if best.VEX == nil && f.VEX != nil {
			best.VEX = f.VEX
		} else if f.VEX != nil && (best.VEX.Status != f.VEX.Status || best.VEX.Justification != f.VEX.Justification) {
			best.VEX = &finding.VEX{Status: finding.VEXUnderInvestigation, Statement: "conflicting scanner VEX statements require review"}
		}
		if best.Title == "" {
			best.Title = f.Title
		}
		if f.Threat.EPSS > best.Threat.EPSS {
			best.Threat.EPSS = f.Threat.EPSS
		}
		if f.Threat.CVSSBase > best.Threat.CVSSBase {
			best.Threat.CVSSBase = f.Threat.CVSSBase
			best.Threat.CVSSVector = f.Threat.CVSSVector
		}
		best.Threat.KEV = best.Threat.KEV || f.Threat.KEV
		if f.Threat.EUExploited && !best.Threat.EUExploited {
			best.Threat.EUExploited, best.Threat.EUVDID, best.Threat.EUExploitedAt = true, f.Threat.EUVDID, f.Threat.EUExploitedAt
		}
		if severityRank(f.Severity) > severityRank(best.Severity) {
			best.Severity = f.Severity
		}
		// What one engine learned about the flaw is true whichever engine's
		// record is the base: the weakness, the vulnerable functions, CISA's
		// assessment, whether the code is in the program, runtime evidence.
		for _, w := range f.Weaknesses {
			best.Weaknesses = appendUnique(best.Weaknesses, w)
		}
		for _, u := range f.Threat.ExploitRefs {
			best.Threat.ExploitRefs = appendUnique(best.Threat.ExploitRefs, u)
		}
		if len(best.Symbols) == 0 {
			best.Symbols = f.Symbols
		}
		if best.Code == nil || (f.Code != nil && (f.Code.Verdict == finding.CodePresent || best.Code.Verdict == finding.CodeAbsent)) {
			best.Code = f.Code
		}
		if best.Threat.CISA == nil {
			best.Threat.CISA = f.Threat.CISA
		}
		if best.Threat.CVSSv4Vector == "" {
			best.Threat.CVSSv4Vector = f.Threat.CVSSv4Vector
		}
		if best.Threat.KEVDueAt.IsZero() {
			best.Threat.KEVDueAt = f.Threat.KEVDueAt
		}
		if best.Reachability == "" || best.Reachability == finding.ReachabilityUnobserved {
			if f.Reachability != "" {
				best.Reachability = f.Reachability
				best.Evidence = f.Evidence
			}
		}
		if best.Category == "" || f.Category == finding.CategorySupplyChain {
			best.Category = f.Category
		}
		if best.Description == "" {
			best.Description = f.Description
		}
		if best.FirstSeen.IsZero() || (!f.FirstSeen.IsZero() && f.FirstSeen.Before(best.FirstSeen)) {
			best.FirstSeen = f.FirstSeen
		}
	}
	return best
}

func adjudicate(group []EngineFinding, engines []EngineProfile, merged finding.Finding) *finding.Consensus {
	found := map[string]EngineFinding{}
	for _, ef := range group {
		found[ef.Engine] = ef
	}
	var reported, missing []string
	for _, e := range engines {
		if _, ok := found[e.Name]; ok {
			reported = append(reported, e.Name)
			continue
		}
		// An engine that does not cover this ecosystem is not a dissenter.
		if !e.covers(pkgType(merged)) {
			continue
		}
		missing = append(missing, e.Name)
	}
	sort.Strings(reported)
	sort.Strings(missing)

	rep := &finding.Consensus{Engines: reported, Missing: missing}

	// Engines that agree a flaw exists often disagree about the fix. Each
	// engine's answer is kept, and the one the plan uses is named with its
	// source, because "upgrade to X" from three tools with three different
	// X is the confusion this package exists to end.
	fixes := map[string]string{}
	distinct := map[string]bool{}
	for _, ef := range group {
		fixes[ef.Engine] = ef.Finding.FixedVersion
		distinct[ef.Finding.FixedVersion] = true
	}
	rep.Fixes = fixes
	if len(distinct) > 1 {
		var parts []string
		for _, name := range reported {
			v := fixes[name]
			if v == "" {
				v = "no fix"
			}
			parts = append(parts, name+": "+v)
		}
		using := merged.FixedVersion
		if using == "" {
			using = "no fix"
		}
		rep.Adjudication = append(rep.Adjudication, fmt.Sprintf(
			"engines disagree on the fix (%s); the plan uses %s, from the %s record, which is the source closest to the package's maintainer",
			strings.Join(parts, "; "), using, orFeed(merged.Feed)))
	}

	switch {
	case len(missing) == 0:
		rep.Tier = string(TierConfirmed)
		rep.Adjudication = append([]string{"every engine that covers this ecosystem reported it"}, rep.Adjudication...)
		return rep
	case len(reported) > 1:
		rep.Tier = string(TierMajority)
	default:
		rep.Tier = string(TierContested)
	}

	// Known cause 1: a CPE match on a distro package that the vendor has
	// already answered. Engines that read vendor VEX stay silent here and they
	// are right to; this is the backport false positive, not a missed finding.
	if merged.Feed == "nvd" && isVendorManaged(pkgType(merged)) {
		var vexAware []string
		for _, name := range missing {
			for _, e := range engines {
				if e.Name == name && e.ConsumesVendorVEX {
					vexAware = append(vexAware, name)
				}
			}
		}
		if len(vexAware) > 0 {
			rep.Tier = string(TierResolved)
			rep.Adjudication = append(rep.Adjudication,
				"matched by NVD CPE data only; "+strings.Join(vexAware, ", ")+
					" consume vendor advisories and stayed silent, which is the signature of a fix the vendor shipped without a version bump")
			return rep
		}
	}

	// Known cause 2: feed timing. If the engines that did report only picked
	// the advisory up recently, the quiet engines are late, not disagreeing.
	if newest, ok := newestFirstSeen(group); ok && time.Since(newest) < LagWindow {
		rep.LagSuspected = true
		rep.Adjudication = append(rep.Adjudication,
			"advisory entered the reporting engine's feed within the last "+LagWindow.String()+
				"; the quiet engines are most likely behind rather than in disagreement")
		if rep.Tier == string(TierContested) {
			rep.Tier = string(TierResolved)
		}
		return rep
	}

	// Known cause 3: the vendor already answered it directly.
	if merged.SupportsExclusion() && merged.VEX.Status == finding.VEXNotAffected && !strings.HasPrefix(merged.VEX.Source, "krino") {
		rep.Tier = string(TierResolved)
		rep.Adjudication = append(rep.Adjudication, "vendor VEX states not affected; the reporting engine is over-flagging")
		return rep
	}

	rep.Adjudication = append(rep.Adjudication,
		"reported by "+strings.Join(reported, ", ")+" but not by "+strings.Join(missing, ", ")+
			"; no known cause for the disagreement, so this one needs a human")
	return rep
}

func orFeed(f string) string {
	if f == "" {
		return "best-sourced"
	}
	return f
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}

func newestFirstSeen(group []EngineFinding) (time.Time, bool) {
	var newest time.Time
	for _, ef := range group {
		if ef.FirstSeen.After(newest) {
			newest = ef.FirstSeen
		}
	}
	return newest, !newest.IsZero()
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
	s := strings.TrimPrefix(f.Package.PURL, "pkg:")
	if i := strings.IndexByte(s, '/'); i > 0 {
		return s[:i]
	}
	return s
}

// isVendorManaged reports whether a package type belongs to an OS vendor that
// publishes its own advisories. NVD-only matches on these are the classic false
// positive: Linux distros backport fixes without bumping versions, and Windows
// cumulative updates supersede KBs without moving every file version.
func isVendorManaged(t string) bool {
	switch t {
	case "rpm", "deb", "apk", "windows-update", "windows-component", "msi":
		return true
	}
	return false
}

func rankFeed(f string) int {
	switch f {
	case "redhat-csaf", "msrc":
		// Vendor-authored advisories outrank everything: they are the only
		// sources that know their own backports and servicing state.
		return 4
	case "alpine-secdb", "debian-oval", "debian-tracker", "ubuntu-oval", "suse", "amazon-alas", "wolfi":
		return 3
	case "osv", "ghsa", "go-vulndb":
		return 2
	case "nvd":
		return 1
	}
	return 0
}

func severityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 5
	case finding.SeverityHigh:
		return 4
	case finding.SeverityMedium:
		return 3
	case finding.SeverityLow:
		return 2
	case finding.SeverityNone:
		return 1
	}
	return 0
}
