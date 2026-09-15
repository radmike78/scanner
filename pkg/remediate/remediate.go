// Package remediate turns a finding into a fix plan.
//
// The gap this closes is the loudest one in the category. Existing scanners say
// "fixable in 3.0.7-19.el9" and stop. They do not say what changes between
// those versions, whether anything you run actually calls the part that
// changed, whether the upgrade drags in new vulnerabilities of its own, or what
// to do when the upgrade is the thing that breaks production. The developer is
// left to find all of that out by shipping it.
//
// So a fix here is not a version string. It is a set of options, each carrying
// a compatibility verdict with the evidence behind it, the consequences of
// taking it, and the steps that would prove it works before anyone merges.
//
// The rule that governs every verdict: missing evidence is reported as unknown,
// never as safe. A scanner that guesses "low risk" and is wrong costs more
// trust than one that says it cannot tell.
package remediate

import (
	"fmt"
	"sort"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// Kind is the shape of a remediation.
type Kind string

const (
	// KindPackageUpgrade upgrades the package in place (a manifest edit, a
	// dependency bump).
	KindPackageUpgrade Kind = "package_upgrade"
	// KindBaseImage moves the image to a newer base tag. Distro packages in a
	// container are fixed this way, not by patching a running container.
	KindBaseImage Kind = "base_image"
	// KindRuntimeDependency changes whatever installs a package at runtime.
	// Drift has no image-rebuild remediation, and telling someone to rebuild is
	// advice that silently does nothing.
	KindRuntimeDependency Kind = "runtime_dependency"
	// KindOSUpdate applies an OS servicing update: a Windows cumulative update,
	// or a package set on a VM guest.
	KindOSUpdate Kind = "os_update"
	// KindRemovePackage deletes a component nothing uses. Often the smallest
	// and safest change available, and nothing in this category offers it.
	KindRemovePackage Kind = "remove_package"
	// KindMitigate is a control that removes exposure without changing the
	// component: a network policy, dropping a capability, disabling a feature.
	KindMitigate Kind = "mitigate"
	// KindAccept is a documented, expiring exception.
	KindAccept Kind = "accept"
)

// Risk is how likely the change is to break the application.
type Risk string

const (
	// RiskMechanical means the change cannot alter behaviour by construction —
	// a distro backport inside the same upstream version, with an unchanged
	// soname. Nothing linked against it needs recompiling.
	RiskMechanical Risk = "mechanical"
	// RiskLow means no interface was removed and nothing observed uses what
	// changed.
	RiskLow Risk = "low"
	// RiskReview means interfaces changed; whether that matters depends on code
	// this tool can see only partially.
	RiskReview Risk = "review"
	// RiskBreaking means a documented incompatible change, or a major version
	// crossing.
	RiskBreaking Risk = "breaking"
	// RiskUnknown means the evidence needed to judge is missing. It is never
	// presented as safe.
	RiskUnknown Risk = "unknown"
)

// Reason is one piece of evidence behind a risk verdict, with where it came
// from so the developer can check it themselves.
type Reason struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Source string `json:"source,omitempty"`
}

// Step is a check that would prove the fix works, in the order to run it.
type Step struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
	// Automated marks steps the tool can run itself in a dry run.
	Automated bool `json:"automated"`
}

// Option is one way to resolve a finding.
type Option struct {
	Kind    Kind     `json:"kind"`
	Title   string   `json:"title"`
	Detail  string   `json:"detail,omitempty"`
	From    string   `json:"from,omitempty"`
	To      string   `json:"to,omitempty"`
	Risk    Risk     `json:"risk"`
	Reasons []Reason `json:"reasons,omitempty"`
	// Consequences are things that are true after taking this option and that
	// a developer would rather know before merging than after.
	Consequences []string `json:"consequences,omitempty"`
	Verification []Step   `json:"verification,omitempty"`
	// Testable marks an option the scanner can build and exercise itself:
	// it can write the Containerfile, build the candidate with Podman, run it
	// unprivileged and report what happened. See pkg/verify.
	Testable bool `json:"testable,omitempty"`
	// Recommended marks the option the tool would take. Exactly one option is
	// recommended, and never silently: its reasons say why.
	Recommended bool `json:"recommended,omitempty"`
}

// KnownIssue is a documented defect in the fixed version, published by whoever
// shipped it. Microsoft lists these with every cumulative update; distros carry
// them in changelogs and errata.
type KnownIssue struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
	Source  string `json:"source,omitempty"`
}

// SemverDelta is the size of a version jump for ecosystems that use semver.
type SemverDelta string

const (
	DeltaPatch   SemverDelta = "patch"
	DeltaMinor   SemverDelta = "minor"
	DeltaMajor   SemverDelta = "major"
	DeltaUnknown SemverDelta = ""
)

// Candidate is what is known about the proposed fixed version. Every field is
// optional; absent fields produce an unknown verdict rather than an optimistic
// one.
type Candidate struct {
	Version string `json:"version"`

	// SameSourceStream means the fix is a backport within the same upstream
	// version — the distro case, where compatibility is a packaging policy
	// rather than a hope.
	SameSourceStream bool `json:"same_source_stream,omitempty"`
	// SONameKnown and SONameChanged come from reading DT_SONAME in the shipped
	// ELF objects. A changed soname is an ABI break; an unchanged one on a
	// distro backport is the strongest compatibility evidence available.
	SONameKnown   bool `json:"soname_known,omitempty"`
	SONameChanged bool `json:"soname_changed,omitempty"`

	SemverDelta       SemverDelta `json:"semver_delta,omitempty"`
	RemovedSymbols    []string    `json:"removed_symbols,omitempty"`
	DeprecatedSymbols []string    `json:"deprecated_symbols,omitempty"`

	RequiresReboot bool         `json:"requires_reboot,omitempty"`
	KnownIssues    []KnownIssue `json:"known_issues,omitempty"`

	// IntroducesFindings counts vulnerabilities the fixed version brings with
	// it — including through new transitive dependencies. Upgrading into a
	// worse position is common and nobody reports it.
	IntroducesFindings int      `json:"introduces_findings,omitempty"`
	NewDependencies    []string `json:"new_dependencies,omitempty"`

	// BaseImage is the tag that carries this fix, when the package comes from a
	// base image rather than the application.
	BaseImage string `json:"base_image,omitempty"`
}

// Usage is what runtime observation says about the component. It is the same
// evidence that drives prioritization, reused to judge upgrade risk: if nothing
// calls the symbols that changed, the upgrade is a different proposition.
type Usage struct {
	Observed     bool     `json:"observed"`
	Loaded       bool     `json:"loaded"`
	WindowHours  float64  `json:"window_hours,omitempty"`
	SymbolsKnown bool     `json:"symbols_known,omitempty"`
	SymbolsUsed  []string `json:"symbols_used,omitempty"`
}

// Plan returns the remediation options for a finding, best first.
func Plan(f finding.Finding, a *asset.Asset, c Candidate, u Usage) []Option {
	var out []Option

	if c.Version != "" || c.BaseImage != "" {
		out = append(out, upgradeOption(f, a, c, u))
	}
	if opt, ok := removeOption(f, u); ok {
		out = append(out, opt)
	}
	if opt, ok := mitigateOption(f, a); ok {
		out = append(out, opt)
	}
	if c.Version == "" && c.BaseImage == "" {
		out = append(out, acceptOption(f))
	}

	recommend(out)
	return out
}

func upgradeOption(f finding.Finding, a *asset.Asset, c Candidate, u Usage) Option {
	opt := Option{
		Kind: upgradeKind(f, a),
		From: version(f),
		To:   c.Version,
	}
	opt.Risk, opt.Reasons = assess(c, u)

	switch opt.Kind {
	case KindBaseImage:
		opt.Title = fmt.Sprintf("Rebuild on %s", or(c.BaseImage, "a newer base image"))
		opt.Detail = fmt.Sprintf("%s is inherited from the base image, so it is fixed by rebuilding, not by patching the running container.", name(f))
	case KindRuntimeDependency:
		opt.Title = fmt.Sprintf("Update whatever installs %s at runtime to %s", name(f), c.Version)
		opt.Detail = "This package is not in the image. It is installed after the container starts, so rebuilding the image will not change it."
	case KindOSUpdate:
		opt.Title = fmt.Sprintf("Apply the update that brings this system to %s", c.Version)
		opt.Detail = "Windows servicing state is replaced wholesale: on a container image that means a newer base tag; on a VM guest, the cumulative update."
	default:
		opt.Title = fmt.Sprintf("Upgrade %s %s → %s", name(f), version(f), c.Version)
	}

	if c.IntroducesFindings > 0 {
		opt.Consequences = append(opt.Consequences,
			fmt.Sprintf("brings %d new finding(s) of its own — check they are not worse than this one", c.IntroducesFindings))
	}
	if len(c.NewDependencies) > 0 {
		opt.Consequences = append(opt.Consequences,
			fmt.Sprintf("pulls in %d new transitive dependenc(ies): %s", len(c.NewDependencies), join(c.NewDependencies, 3)))
	}
	if c.RequiresReboot {
		opt.Consequences = append(opt.Consequences, "requires a reboot, so it needs a maintenance window rather than a rolling update")
	}
	for _, ki := range c.KnownIssues {
		opt.Consequences = append(opt.Consequences, fmt.Sprintf("known issue in the fixed version: %s (%s)", ki.Summary, or(ki.ID, ki.Source)))
	}

	opt.Verification = verification(opt.Kind, opt.Risk, u)
	opt.Testable = testable(opt.Kind, f, a, c)
	return opt
}

// testable reports whether this option can be built and exercised
// automatically. The test is a container build, so it needs a container image
// to start from and a change a package manager can apply — a Windows guest
// update or a Java fat-jar coordinate cannot be exercised this way, and saying
// so is better than offering a button that fails.
func testable(k Kind, f finding.Finding, a *asset.Asset, c Candidate) bool {
	if c.Version == "" && c.BaseImage == "" {
		return false
	}
	switch k {
	case KindBaseImage, KindPackageUpgrade, KindRuntimeDependency:
	default:
		return false
	}
	if a != nil {
		if a.Platform.IsWindows() {
			return false
		}
		switch a.Kind {
		case asset.KindContainerImage, asset.KindRunningContainer:
		default:
			return false
		}
	}
	if f.Package == nil {
		return false
	}
	switch f.Package.Type {
	case "rpm", "deb", "apk", "python", "pypi", "npm", "gem":
		return true
	}
	return c.BaseImage != ""
}

// assess is the compatibility verdict. Order matters: the strongest evidence is
// checked first, and anything unevidenced falls through to unknown.
func assess(c Candidate, u Usage) (Risk, []Reason) {
	var reasons []Reason

	// Distro backports are the common case in containers and the one existing
	// tools handle worst: they report the CVE, propose the upgrade, and say
	// nothing about the fact that the packaging policy guarantees the ABI.
	if c.SameSourceStream && c.SONameKnown && !c.SONameChanged {
		reasons = append(reasons, Reason{
			Code:   "distro_backport_abi_stable",
			Detail: "the fix is a backport within the same upstream version and the shared library soname is unchanged, so nothing linked against it needs rebuilding",
			Source: "package metadata + DT_SONAME",
		})
		return withIssues(RiskMechanical, reasons, c)
	}

	switch c.SemverDelta {
	case DeltaPatch:
		reasons = append(reasons, Reason{Code: "semver_patch", Detail: "patch release: no interface changes are declared"})
		if len(c.RemovedSymbols) == 0 {
			return withIssues(RiskLow, reasons, c)
		}
	case DeltaMinor:
		reasons = append(reasons, Reason{Code: "semver_minor", Detail: "minor release: additions are expected, removals are not"})
		if len(c.RemovedSymbols) == 0 {
			return withIssues(RiskLow, reasons, c)
		}
	case DeltaMajor:
		reasons = append(reasons, Reason{Code: "semver_major", Detail: "major release: the maintainers are declaring incompatible changes"})
		if u.SymbolsKnown && len(intersect(c.RemovedSymbols, u.SymbolsUsed)) == 0 {
			reasons = append(reasons, Reason{
				Code:   "removed_symbols_unused",
				Detail: fmt.Sprintf("none of the %d removed symbols appear in the code paths observed running", len(c.RemovedSymbols)),
				Source: "runtime evidence",
			})
			return withIssues(RiskReview, reasons, c)
		}
		return withIssues(RiskBreaking, reasons, c)
	default:
		if c.SONameKnown && c.SONameChanged {
			reasons = append(reasons, Reason{Code: "soname_changed", Detail: "the shared library soname changes, which is an ABI break: dependents must be rebuilt", Source: "DT_SONAME"})
			return withIssues(RiskBreaking, reasons, c)
		}
		reasons = append(reasons, Reason{
			Code:   "no_compatibility_data",
			Detail: "no version-delta, soname or symbol data for this package, so the upgrade's compatibility cannot be judged here — treat it as unreviewed, not as safe",
		})
		return withIssues(RiskUnknown, reasons, c)
	}

	// Interfaces were removed. Runtime evidence decides how much that matters.
	hit := intersect(c.RemovedSymbols, u.SymbolsUsed)
	switch {
	case u.SymbolsKnown && len(hit) > 0:
		reasons = append(reasons, Reason{
			Code:   "removed_symbols_used",
			Detail: fmt.Sprintf("%d removed symbol(s) are called by code observed running: %s", len(hit), join(hit, 3)),
			Source: "runtime evidence",
		})
		return withIssues(RiskBreaking, reasons, c)
	case u.SymbolsKnown:
		reasons = append(reasons, Reason{
			Code:   "removed_symbols_unused",
			Detail: fmt.Sprintf("%d symbol(s) were removed, none of them used by the code observed running", len(c.RemovedSymbols)),
			Source: "runtime evidence",
		})
		return withIssues(RiskLow, reasons, c)
	default:
		reasons = append(reasons, Reason{
			Code:   "removed_symbols_unverified",
			Detail: fmt.Sprintf("%d symbol(s) were removed and there is no symbol-level evidence for this workload, so someone has to check the call sites", len(c.RemovedSymbols)),
		})
		return withIssues(RiskReview, reasons, c)
	}
}

// withIssues raises a verdict when the vendor documents defects in the fix.
// Published known issues outrank inference every time.
func withIssues(r Risk, reasons []Reason, c Candidate) (Risk, []Reason) {
	if len(c.KnownIssues) == 0 {
		return r, reasons
	}
	for _, ki := range c.KnownIssues {
		reasons = append(reasons, Reason{Code: "known_issue", Detail: ki.Summary, Source: or(ki.Source, ki.ID)})
	}
	if r == RiskMechanical || r == RiskLow {
		return RiskReview, reasons
	}
	return r, reasons
}

// removeOption offers deletion when nothing has used the component. It is
// deliberately conservative: it needs positive, clean, long coverage, and it
// still says out loud that startup and error paths may not have been exercised.
func removeOption(f finding.Finding, u Usage) (Option, bool) {
	if !u.Observed || u.Loaded || u.WindowHours < 24*7 {
		return Option{}, false
	}
	return Option{
		Kind:   KindRemovePackage,
		Title:  fmt.Sprintf("Remove %s from the image", name(f)),
		Detail: fmt.Sprintf("Nothing loaded this package in %.0f days of runtime observation. Deleting it is a smaller change than upgrading it, and it removes the finding permanently rather than until the next advisory.", u.WindowHours/24),
		Risk:   RiskReview,
		Reasons: []Reason{{
			Code:   "unused_at_runtime",
			Detail: "no execution, library load or file access attributed to this package during the observed window",
			Source: "runtime evidence",
		}, {
			Code:   "startup_paths_unproven",
			Detail: "observation covers what ran; rarely-exercised startup, cron and error paths may still need it",
		}},
		Verification: []Step{
			{Name: "Build without it", Detail: "rebuild the image with the package removed", Automated: true},
			{Name: "Start and compare", Detail: "start the candidate and compare its process, library and socket behaviour against the recorded baseline", Automated: true},
			{Name: "Exercise startup paths", Detail: "run the workload's own tests, and its first-run path, which steady-state observation does not cover", Automated: false},
		},
	}, true
}

func mitigateOption(f finding.Finding, a *asset.Asset) (Option, bool) {
	if a == nil || a.Workload == nil {
		return Option{}, false
	}
	w := a.Workload
	switch {
	case w.Privileged || w.HostPID || w.HostNetwork:
		return Option{
			Kind:    KindMitigate,
			Title:   "Drop the host privileges this workload holds",
			Detail:  "This does not remove the vulnerability, but it removes the part that makes exploiting it reach the node.",
			Risk:    RiskReview,
			Reasons: []Reason{{Code: "blast_radius", Detail: "the workload runs privileged or shares a host namespace, which is what raised this finding's score"}},
			Verification: []Step{
				{Name: "Check what needs the privilege", Detail: "compare the recorded syscall and file-access baseline against what the privilege actually grants", Automated: true},
				{Name: "Roll one replica", Detail: "deploy the reduced context to a single replica and compare behaviour before rolling out", Automated: false},
			},
		}, true
	case w.Exposure == asset.ExposureInternet:
		return Option{
			Kind:    KindMitigate,
			Title:   "Restrict exposure while the fix is prepared",
			Detail:  "An ingress or network policy change removes the reachable path without touching the application.",
			Risk:    RiskReview,
			Reasons: []Reason{{Code: "exposure", Detail: "the workload is reachable from outside the cluster, which is a large part of this finding's score"}},
			Verification: []Step{
				{Name: "Confirm the callers", Detail: "check observed inbound connections before narrowing the policy", Automated: true},
			},
		}, true
	}
	return Option{}, false
}

func acceptOption(f finding.Finding) Option {
	detail := "No fixed version exists."
	if f.FixState == finding.FixStateWontFix {
		detail = "The vendor has stated this will not be fixed."
	}
	return Option{
		Kind:    KindAccept,
		Title:   "Record an expiring exception",
		Detail:  detail + " An exception with an owner, a justification and an expiry date is an answer; leaving it in the queue to be re-triaged every week is not.",
		Risk:    RiskUnknown,
		Reasons: []Reason{{Code: "no_fix", Detail: string(f.FixState)}},
		Verification: []Step{
			{Name: "Re-check on expiry", Detail: "the exception expires and returns to the queue automatically", Automated: true},
		},
	}
}

// verification is the proof-before-merge sequence. The baseline comparison is
// the step nothing else in this category can offer: the agent already recorded
// how this workload behaves, so a candidate build can be held against it.
func verification(k Kind, r Risk, u Usage) []Step {
	steps := []Step{
		{Name: "Build the candidate", Detail: "build the image or manifest with the change applied", Automated: true},
		{Name: "Re-scan it", Detail: "confirm this finding is gone and report anything the upgrade introduced", Automated: true},
	}
	if u.Observed {
		steps = append(steps, Step{
			Name:      "Compare against the runtime baseline",
			Detail:    "start the candidate and check it still executes the same binaries, loads the same libraries and opens the same sockets as the recorded baseline",
			Automated: true,
		})
	} else {
		steps = append(steps, Step{
			Name:      "No baseline to compare against",
			Detail:    "this workload has no runtime coverage, so behavioural regressions will not be caught here — deploy it behind a canary",
			Automated: false,
		})
	}
	if r == RiskReview || r == RiskBreaking || r == RiskUnknown {
		steps = append(steps, Step{
			Name:      "Run the workload's own tests",
			Detail:    "interface changes are involved; the project's test suite is the only thing that speaks for its own call sites",
			Automated: false,
		})
	}
	if k == KindOSUpdate {
		steps = append(steps, Step{
			Name:      "Stage the rollout",
			Detail:    "apply to one guest, confirm it boots and its services come back, then roll the rest",
			Automated: false,
		})
	}
	return steps
}

// recommend picks the option to lead with. A mitigation is never recommended
// over a real fix, however much safer it looks: a network policy that hides an
// exploitable component is a stopgap, and presenting it as the answer is the
// same trick as ranking on CVSS — it optimises the number rather than the risk.
// When the only real fix is a breaking one, the fix still leads, and the
// mitigation is offered explicitly as cover while it is prepared.
func recommend(opts []Option) {
	if len(opts) == 0 {
		return
	}
	best, bestRank := -1, 99
	for i, o := range opts {
		if !resolves(o.Kind) {
			continue
		}
		if r := riskRank(o.Risk); r < bestRank {
			best, bestRank = i, r
		}
	}
	if best < 0 {
		// Nothing removes the finding: lead with the least-bad control.
		for i, o := range opts {
			if r := riskRank(o.Risk); r < bestRank {
				best, bestRank = i, r
			}
		}
	}
	if best < 0 {
		return
	}
	opts[best].Recommended = true

	// A breaking or unreviewable fix is worth pairing with cover.
	if opts[best].Risk == RiskBreaking || opts[best].Risk == RiskUnknown {
		for i := range opts {
			if opts[i].Kind == KindMitigate {
				opts[i].Detail += " Treat this as cover while the fix is prepared, not as the resolution."
			}
		}
	}

	sort.SliceStable(opts, func(i, j int) bool {
		if opts[i].Recommended != opts[j].Recommended {
			return opts[i].Recommended
		}
		if resolves(opts[i].Kind) != resolves(opts[j].Kind) {
			return resolves(opts[i].Kind)
		}
		return riskRank(opts[i].Risk) < riskRank(opts[j].Risk)
	})
}

// resolves reports whether an option actually removes the finding rather than
// reducing the chance of it being exploited.
func resolves(k Kind) bool {
	switch k {
	case KindPackageUpgrade, KindBaseImage, KindRuntimeDependency, KindOSUpdate, KindRemovePackage:
		return true
	}
	return false
}

func riskRank(r Risk) int {
	switch r {
	case RiskMechanical:
		return 0
	case RiskLow:
		return 1
	case RiskReview:
		return 2
	case RiskUnknown:
		return 3
	case RiskBreaking:
		return 4
	}
	return 3
}

func upgradeKind(f finding.Finding, a *asset.Asset) Kind {
	if f.Drift {
		return KindRuntimeDependency
	}
	if f.Package != nil {
		switch f.Package.Type {
		case "windows-update", "windows-component", "msi":
			return KindOSUpdate
		case "rpm", "deb", "apk":
			if a != nil && a.Kind == asset.KindVMDisk {
				return KindOSUpdate
			}
			return KindBaseImage
		}
	}
	return KindPackageUpgrade
}

func name(f finding.Finding) string {
	if f.Package != nil {
		return f.Package.Name
	}
	return "the affected component"
}

func version(f finding.Finding) string {
	if f.Package != nil {
		return f.Package.Version
	}
	return ""
}

func intersect(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(b))
	for _, s := range b {
		set[s] = struct{}{}
	}
	var out []string
	for _, s := range a {
		if _, ok := set[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

func join(in []string, max int) string {
	if len(in) <= max {
		return fmt.Sprint(joinAll(in))
	}
	return fmt.Sprintf("%s and %d more", joinAll(in[:max]), len(in)-max)
}

func joinAll(in []string) string {
	out := ""
	for i, s := range in {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
