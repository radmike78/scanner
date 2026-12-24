package match

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/redhatoval"
	"github.com/radmike78/scanner/pkg/redhatvex"
)

// ovalIndex reads the definitions fixture the reader's own tests use,
// through the index file it writes.
func ovalIndex(t *testing.T) *redhatoval.Index {
	t.Helper()
	raw, err := os.ReadFile("../redhatoval/testdata/rhel-8.oval.xml")
	if err != nil {
		t.Fatal(err)
	}
	defs, err := redhatoval.Parse(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return redhatoval.NewIndex("8", defs)
}

// Red Hat says what is unfixed twice. Its VEX names source packages; its
// definitions name the binary packages. Where both know a CVE, the
// definitions say which of a source's packages it is about. A CVE only
// the definitions have is reported from them.
func TestRedHatsDefinitionsSettleWhatItsVEXLeavesOpen(t *testing.T) {
	db := index(t, entry(t, rhsa("RHSA-1", "Red Hat:enterprise_linux:8::baseos", "libsolv", "0.7.20-6.el8", "CVE-SETTLED")))
	db.repoCPE = map[string][]string{"rhel-8-for-x86_64-baseos-rpms": {"cpe:/o:redhat:enterprise_linux:8::baseos"}}
	db.UseRedHatVEX(vexIndex(map[string]redhatvex.Record{
		// The Python 3.8 module is affected, and VEX says so by the
		// names of its sources, one of which every RHEL 8 system has a
		// different build of.
		"CVE-2021-28861": redhatvex.NewRecord("python: open redirection", []redhatvex.Row{
			{Product: "enterprise_linux:8", Package: "python-six", Source: true, State: redhatvex.Affected, Impact: "Moderate"},
			{Product: "enterprise_linux:8", Package: "python38-six", State: redhatvex.Affected, Impact: "Moderate"}}),
		// Something the definitions do not know: VEX stands.
		"CVE-VEXONLY": redhatvex.NewRecord("", []redhatvex.Row{{Product: "enterprise_linux:8", Package: "python-six", Source: true, State: redhatvex.WillNotFix}}),
	}), true)
	db.UseRedHatOVAL("8", ovalIndex(t))
	if !db.HasRedHatOVAL("8") || db.HasRedHatOVAL("9") {
		t.Fatal("which releases have definitions")
	}

	a := rpmAsset("rhel", "8.10", []string{"rhel-8-for-x86_64-baseos-rpms"},
		asset.Package{Name: "python3-six", SourceName: "python-six", Version: "1.11.0-8.el8"},
		asset.Package{Name: "python38-six", SourceName: "python3x-six", Version: "1.12.0-10.module+el8.9.0+1", Module: "python38:3.8:8090020230810:abc"},
		asset.Package{Name: "libsolv", SourceName: "libsolv", Version: "0.7.20-6.el8"})
	got := map[string]finding.Finding{}
	for _, f := range db.Match(a) {
		got[f.RuleID+"@"+f.Package.Name] = f
	}
	want := []string{"CVE-VEXONLY@python3-six", "CVE-2021-28861@python38-six", "CVE-2026-155100@libsolv"}
	if len(got) != len(want) {
		t.Fatalf("findings: %s", rules(db.Match(a)))
	}
	for _, w := range want {
		if _, ok := got[w]; !ok {
			t.Errorf("%s is missing: %s", w, rules(db.Match(a)))
		}
	}
	lib := got["CVE-2026-155100@libsolv"]
	if lib.Feed != "redhat-oval" || lib.FixState != finding.FixStateDeferred || lib.Severity != finding.SeverityMedium || !strings.Contains(lib.Title, "libsolv") || !strings.Contains(lib.Description, "deferred") {
		t.Errorf("from the definitions alone: %+v", lib)
	}
	// VEX names python38-six without saying it is a module's package, so
	// it does not match the module build that is installed. The
	// definitions name it, and it is reported from them.
	if f := got["CVE-2021-28861@python38-six"]; f.Feed != "redhat-oval" || f.FixState != finding.FixStateNotFixed {
		t.Errorf("the module's own package: %+v", f)
	}

	// Another release's definitions say nothing about this image, and
	// without any, VEX is what there is.
	nine := rpmAsset("rhel", "9.4", nil, asset.Package{Name: "libsolv", SourceName: "libsolv", Version: "0.7.24-2.el9"})
	if out := rules(db.Match(nine)); strings.Contains(out, "CVE-2026-155100") {
		t.Errorf("RHEL 8's definitions were used for RHEL 9: %s", out)
	}
	bare := index(t)
	bare.UseRedHatVEX(db.vex, true)
	if out := rules(bare.Match(a)); !strings.Contains(out, "CVE-2021-28861@python3-six") {
		t.Errorf("without the definitions VEX's source match stands: %s", out)
	}
	// The definitions alone, with no VEX at all.
	only := index(t)
	only.UseRedHatOVAL("8", ovalIndex(t))
	if out := rules(only.Match(a)); !strings.Contains(out, "CVE-2026-155100@libsolv") || !strings.Contains(out, "CVE-2021-28861@python38-six") || strings.Contains(out, "python3-six") {
		t.Errorf("the definitions alone: %s", out)
	}
	// A CVE a fix advisory settled is not reported again from them.
	settled := index(t, entry(t, rhsa("RHSA-2", "Red Hat:enterprise_linux:8::baseos", "libsolv", "0.7.20-6.el8", "CVE-2026-155100")))
	settled.repoCPE = db.repoCPE
	settled.UseRedHatOVAL("8", ovalIndex(t))
	if out := rules(settled.Match(a)); strings.Contains(out, "CVE-2026-155100") {
		t.Errorf("a settled CVE came back: %s", out)
	}
}
