package remediate

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func f(pkgType, version string) finding.Finding {
	return finding.Finding{
		RuleID: "CVE-2024-0001", Asset: "container_image:sha256:abc",
		FixState: finding.FixStateFixed,
		Package:  &finding.PackageRef{PackageID: "p1", Name: "libfoo", Version: version, Type: pkgType},
	}
}

func recommended(opts []Option) Option {
	for _, o := range opts {
		if o.Recommended {
			return o
		}
	}
	return Option{}
}

func TestDistroBackportIsCalledMechanicalWithItsEvidence(t *testing.T) {
	c := Candidate{Version: "3.0.7-19.el9", SameSourceStream: true, SONameKnown: true, SONameChanged: false,
		BaseImage: "ubi9:9.4-1123"}
	opt := recommended(Plan(f("rpm", "3.0.7-18.el9"), nil, c, Usage{}))
	if opt.Risk != RiskMechanical {
		t.Fatalf("risk = %q, want mechanical: a backport in the same stream with an unchanged soname cannot break a caller", opt.Risk)
	}
	if opt.Kind != KindBaseImage {
		t.Fatalf("kind = %q, want base_image for a distro package in a container image", opt.Kind)
	}
	if !strings.Contains(strings.ToLower(opt.Reasons[0].Detail), "soname is unchanged") {
		t.Fatalf("reasons = %+v, want the soname evidence spelled out", opt.Reasons)
	}
}

func TestChangedSonameIsBreaking(t *testing.T) {
	c := Candidate{Version: "4.0.0-1.el9", SONameKnown: true, SONameChanged: true}
	opt := recommended(Plan(f("rpm", "3.0.7-18.el9"), nil, c, Usage{}))
	if opt.Risk != RiskBreaking {
		t.Fatalf("risk = %q, want breaking: dependents must be rebuilt against a new soname", opt.Risk)
	}
}

func TestMissingCompatibilityDataIsUnknownNotSafe(t *testing.T) {
	opt := recommended(Plan(f("npm", "1.0.0"), nil, Candidate{Version: "1.0.1"}, Usage{}))
	if opt.Risk != RiskUnknown {
		t.Fatalf("risk = %q, want unknown when nothing is known about the delta", opt.Risk)
	}
	if !strings.Contains(strings.Join(details(opt.Reasons), " "), "not as safe") {
		t.Fatalf("reasons = %+v, want it stated that unreviewed is not the same as safe", opt.Reasons)
	}
}

func TestRuntimeEvidenceDowngradesAMajorUpgradeToReview(t *testing.T) {
	c := Candidate{Version: "3.0.0", SemverDelta: DeltaMajor, RemovedSymbols: []string{"OldClient", "legacyAuth"}}
	blind := recommended(Plan(f("npm", "2.4.0"), nil, c, Usage{}))
	if blind.Risk != RiskBreaking {
		t.Fatalf("risk without evidence = %q, want breaking", blind.Risk)
	}
	informed := recommended(Plan(f("npm", "2.4.0"), nil, c, Usage{
		Observed: true, Loaded: true, SymbolsKnown: true, SymbolsUsed: []string{"request", "parse"},
	}))
	if informed.Risk != RiskReview {
		t.Fatalf("risk with evidence = %q, want review once we can see the removed symbols are unused", informed.Risk)
	}
}

func TestRemovedSymbolsThatAreActuallyCalledStayBreaking(t *testing.T) {
	c := Candidate{Version: "2.0.0", SemverDelta: DeltaMinor, RemovedSymbols: []string{"legacyAuth"}}
	opt := recommended(Plan(f("npm", "1.9.0"), nil, c, Usage{
		Observed: true, Loaded: true, SymbolsKnown: true, SymbolsUsed: []string{"legacyAuth"},
	}))
	if opt.Risk != RiskBreaking {
		t.Fatalf("risk = %q, want breaking when the removed symbol is one the code calls", opt.Risk)
	}
	if !strings.Contains(strings.Join(details(opt.Reasons), " "), "legacyAuth") {
		t.Fatalf("reasons = %+v, want the offending symbol named", opt.Reasons)
	}
}

func TestKnownIssuesRaiseTheVerdictAndAreQuoted(t *testing.T) {
	c := Candidate{
		Version: "10.0.20348.2340", RequiresReboot: true,
		KnownIssues: []KnownIssue{{ID: "KB5034129", Summary: "some devices fail to resume from sleep", Source: "MSRC"}},
	}
	opt := recommended(Plan(f("windows-update", "10.0.20348.1970"), nil, c, Usage{}))
	if opt.Kind != KindOSUpdate {
		t.Fatalf("kind = %q, want os_update", opt.Kind)
	}
	// Windows servicing carries no soname or semver signal, so the compatibility
	// verdict stays unknown — which ranks worse than review, not better. The
	// documented defect must not soften that.
	if opt.Risk != RiskUnknown {
		t.Fatalf("risk = %q, want unknown: nothing here lets us judge compatibility", opt.Risk)
	}
	if !strings.Contains(strings.Join(details(opt.Reasons), " "), "resume from sleep") {
		t.Fatalf("reasons = %+v, want the vendor's known issue recorded as evidence", opt.Reasons)
	}
	all := strings.Join(opt.Consequences, " ")
	if !strings.Contains(all, "resume from sleep") || !strings.Contains(all, "reboot") {
		t.Fatalf("consequences = %v, want the known issue and the reboot both stated", opt.Consequences)
	}
}

func TestAKnownIssueDowngradesAnOtherwiseSafeUpgrade(t *testing.T) {
	c := Candidate{Version: "3.0.7-19.el9", SameSourceStream: true, SONameKnown: true}
	clean := recommended(Plan(f("rpm", "3.0.7-18.el9"), nil, c, Usage{}))
	if clean.Risk != RiskMechanical {
		t.Fatalf("risk = %q, want mechanical without known issues", clean.Risk)
	}
	c.KnownIssues = []KnownIssue{{ID: "RHBZ-1", Summary: "regression in FIPS mode", Source: "errata"}}
	withIssue := recommended(Plan(f("rpm", "3.0.7-18.el9"), nil, c, Usage{}))
	if withIssue.Risk != RiskReview {
		t.Fatalf("risk = %q, want review: a published defect outranks our inference", withIssue.Risk)
	}
}

func TestUpgradesThatMakeThingsWorseSaySo(t *testing.T) {
	c := Candidate{Version: "2.0.0", SemverDelta: DeltaMinor, IntroducesFindings: 3,
		NewDependencies: []string{"a", "b", "c", "d"}}
	opt := recommended(Plan(f("npm", "1.9.0"), nil, c, Usage{}))
	joined := strings.Join(opt.Consequences, " ")
	if !strings.Contains(joined, "3 new finding") {
		t.Fatalf("consequences = %v, want the new findings reported before anyone merges", opt.Consequences)
	}
	if !strings.Contains(joined, "and 1 more") {
		t.Fatalf("consequences = %v, want the dependency list summarised", opt.Consequences)
	}
}

func TestDriftIsFixedWhereItIsInstalled(t *testing.T) {
	fi := f("python", "2.19.1")
	fi.Drift = true
	opt := recommended(Plan(fi, nil, Candidate{Version: "2.20.0", SemverDelta: DeltaMinor}, Usage{}))
	if opt.Kind != KindRuntimeDependency {
		t.Fatalf("kind = %q, want runtime_dependency: a rebuild does not touch a package installed at startup", opt.Kind)
	}
	if !strings.Contains(opt.Detail, "not in the image") {
		t.Fatalf("detail = %q, want it explained that rebuilding will not help", opt.Detail)
	}
}

func TestRemovingAnUnusedPackageIsOfferedAfterLongCleanCoverage(t *testing.T) {
	opts := Plan(f("rpm", "1.0"), nil, Candidate{Version: "1.1", SameSourceStream: true, SONameKnown: true},
		Usage{Observed: true, Loaded: false, WindowHours: 30 * 24})
	var found bool
	for _, o := range opts {
		if o.Kind == KindRemovePackage {
			found = true
			if !strings.Contains(strings.Join(details(o.Reasons), " "), "startup") {
				t.Fatalf("reasons = %+v, want the caveat that startup paths were not exercised", o.Reasons)
			}
		}
	}
	if !found {
		t.Fatal("no removal option offered for a package nothing loaded in 30 days")
	}
}

func TestRemovalIsNotOfferedOnThinEvidence(t *testing.T) {
	for _, u := range []Usage{
		{Observed: false},
		{Observed: true, WindowHours: 48},
		{Observed: true, Loaded: true, WindowHours: 30 * 24},
	} {
		for _, o := range Plan(f("rpm", "1.0"), nil, Candidate{Version: "1.1"}, u) {
			if o.Kind == KindRemovePackage {
				t.Fatalf("removal offered on usage %+v", u)
			}
		}
	}
}

func TestAMitigationNeverOutranksARealFix(t *testing.T) {
	a := &asset.Asset{ID: "container_image:sha256:abc",
		Workload: &asset.Workload{Exposure: asset.ExposureInternet, Privileged: true}}
	c := Candidate{Version: "3.0.0", SemverDelta: DeltaMajor, RemovedSymbols: []string{"X"}}
	opts := Plan(f("npm", "2.0.0"), a, c, Usage{})
	rec := recommended(opts)
	if rec.Kind == KindMitigate {
		t.Fatal("a mitigation was recommended over a real fix: hiding an exploitable component is a stopgap, not the answer")
	}
	var mit Option
	for _, o := range opts {
		if o.Kind == KindMitigate {
			mit = o
		}
	}
	if !strings.Contains(mit.Detail, "cover while the fix is prepared") {
		t.Fatalf("mitigation detail = %q, want it framed as interim cover for a breaking fix", mit.Detail)
	}
}

func TestNoFixAvailableProducesAnExpiringException(t *testing.T) {
	fi := f("rpm", "2.34-60.el9")
	fi.FixState = finding.FixStateWontFix
	opts := Plan(fi, nil, Candidate{}, Usage{})
	rec := recommended(opts)
	if rec.Kind != KindAccept {
		t.Fatalf("kind = %q, want an expiring exception when there is nothing to upgrade to", rec.Kind)
	}
	if !strings.Contains(rec.Detail, "expiry") {
		t.Fatalf("detail = %q, want the expiry stated", rec.Detail)
	}
}

func TestVerificationAlwaysProvesTheFixBeforeAHumanMerges(t *testing.T) {
	opt := recommended(Plan(f("npm", "1.0.0"), nil, Candidate{Version: "1.0.1", SemverDelta: DeltaPatch},
		Usage{Observed: true, Loaded: true}))
	var names []string
	for _, s := range opt.Verification {
		names = append(names, s.Name)
	}
	joined := strings.Join(names, " | ")
	for _, want := range []string{"Build the candidate", "Re-scan it", "Compare against the runtime baseline"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("verification = %q, missing %q", joined, want)
		}
	}
}

func TestWithoutCoverageTheReportSaysRegressionsWillNotBeCaught(t *testing.T) {
	opt := recommended(Plan(f("npm", "1.0.0"), nil, Candidate{Version: "1.0.1", SemverDelta: DeltaPatch}, Usage{}))
	var joined string
	for _, s := range opt.Verification {
		joined += s.Name + " " + s.Detail + " "
	}
	if !strings.Contains(joined, "no runtime coverage") {
		t.Fatalf("verification = %q, want it stated that there is no baseline to compare against", joined)
	}
}

func details(rs []Reason) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Detail)
	}
	return out
}
