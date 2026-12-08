package match

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/redhatvex"
)

func vexIndex(recs map[string]redhatvex.Record) *redhatvex.Index {
	return &redhatvex.Index{Version: 1, CVEs: recs}
}

func TestProductCovers(t *testing.T) {
	img := map[string]bool{"enterprise_linux:9::baseos": true, "openshift:4.16::el9": true}
	for vex, want := range map[string]bool{
		"enterprise_linux:9": true, "enterprise_linux:8": false, "openshift:4": true, "openshift:4.1": false,
		"openshift:4.16": true, "rhel_eus:9.2::baseos": false, "enterprise_linux:9::appstream": false, "openshift_ai": false,
	} {
		if productCovers(vex, img) != want {
			t.Errorf("%s: want %v", vex, want)
		}
	}
}

// Red Hat's VEX adds what fix advisories cannot say, and never contradicts
// one: a CVE an advisory settled for the package is not re-reported.
func TestVEXAddsUnfixedCVEsOnly(t *testing.T) {
	db := index(t, entry(t, rhsa("RHSA-1", "Red Hat:enterprise_linux:9::baseos", "openssl-libs", "1:3.0.7-20.el9", "CVE-SETTLED")))
	db.repoCPE = map[string][]string{"rhel-9-for-x86_64-baseos-rpms": {"cpe:/o:redhat:enterprise_linux:9::baseos"}}
	db.UseRedHatVEX(vexIndex(map[string]redhatvex.Record{
		"CVE-SETTLED":  redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:9", Package: "openssl", State: redhatvex.Affected}}),
		"CVE-DEFERRED": redhatvex.NewRecord("openssl: x", []redhatvex.Row{{Product: "enterprise_linux:9", Package: "openssl", State: redhatvex.FixDeferred, Impact: "Low"}}),
		"CVE-WONTFIX":  redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:9", Package: "openssl", Source: true, State: redhatvex.WillNotFix, Impact: "Moderate"}}),
		"CVE-RHEL8":    redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:8", Package: "openssl", State: redhatvex.Affected}}),
		"CVE-MODULE":   redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:9", Package: "openssl", Module: "openssl:3", State: redhatvex.Affected}}),
		"CVE-OTHERBIN": redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:9", Package: "openssl-perl", State: redhatvex.Affected}}),
	}), true)
	a := rpmAsset("rhel", "9.4", []string{"rhel-9-for-x86_64-baseos-rpms"},
		asset.Package{Name: "openssl-libs", SourceName: "openssl", Version: "1:3.0.7-27.el9"})
	got := map[string]finding.Finding{}
	for _, f := range db.Match(a) {
		got[f.RuleID] = f
	}
	if len(got) != 2 {
		t.Fatalf("findings: %v", rules(db.Match(a)))
	}
	if f := got["CVE-DEFERRED"]; f.FixState != finding.FixStateDeferred || f.Severity != finding.SeverityLow || f.Feed != "redhat-vex" || !strings.Contains(f.Description, "deferred") {
		t.Errorf("deferred: %+v", f)
	}
	if f := got["CVE-WONTFIX"]; f.FixState != finding.FixStateWontFix || f.Severity != finding.SeverityMedium {
		t.Errorf("won't fix: %+v", f)
	}
	if gaps := db.Coverage(a); len(gaps) != 0 {
		t.Errorf("gaps %v", gaps)
	}
}

// Rebuilds ship RHEL's sources, so Red Hat's statement about RHEL applies.
func TestVEXForRebuildsAndItsAbsence(t *testing.T) {
	db := index(t)
	db.UseRedHatVEX(vexIndex(map[string]redhatvex.Record{
		"CVE-1": redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:9", Package: "gawk", State: redhatvex.Affected}}),
	}), true)
	a := rpmAsset("rocky", "9.3", nil, asset.Package{Name: "gawk", SourceName: "gawk", Version: "5.1.0-6.el9"})
	if got := rules(db.Match(a)); got != "CVE-1@gawk→" {
		t.Fatal(got)
	}
	// Asked for, but not available: a gap. Not asked for: none.
	db.UseRedHatVEX(nil, true)
	if gaps := db.Coverage(a); len(gaps) != 1 || !strings.Contains(gaps[0], "VEX") {
		t.Errorf("gaps %v", gaps)
	}
	db.UseRedHatVEX(nil, false)
	if gaps := db.Coverage(a); len(gaps) != 0 {
		t.Errorf("opted out, gaps %v", gaps)
	}
}
