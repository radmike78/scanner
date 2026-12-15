package reach

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func fixture(fns map[string]bool) (*asset.Asset, finding.Finding) {
	a := &asset.Asset{
		ID: "img",
		Packages: []asset.Package{{ID: "golang:golang.org/x/net:0.20.0", Name: "golang.org/x/net", Version: "0.20.0",
			Type: "golang", Locations: []string{"/app"}}},
		Binaries: []asset.Binary{{Path: "/app", Language: "go", FunctionCount: len(fns), Functions: fns}},
	}
	f := finding.Finding{RuleID: "CVE-1", Asset: "img",
		Package: &finding.PackageRef{PackageID: "golang:golang.org/x/net:0.20.0", Name: "golang.org/x/net", Type: "golang"},
		Symbols: []string{"golang.org/x/net/html.Parse", "golang.org/x/net/html.(*Tokenizer).Next"}}
	return a, f
}

func TestAbsentFunctionsProduceAJustifiedNotAffected(t *testing.T) {
	a, f := fixture(map[string]bool{"main.main": true, "golang.org/x/net/http2.(*Framer).ReadFrame": true})
	got := Check(a, []finding.Finding{f})[0]
	if got.Code == nil || got.Code.Verdict != finding.CodeAbsent {
		t.Fatalf("code = %+v", got.Code)
	}
	if got.VEX == nil || got.VEX.Status != finding.VEXNotAffected || got.VEX.Justification != "vulnerable_code_not_present" || got.VEX.Statement == "" {
		t.Errorf("vex = %+v: absent must come with a justification and a statement", got.VEX)
	}
}

func TestPresentFunctionsAreReportedInEveryReceiverForm(t *testing.T) {
	for name, fns := range map[string]map[string]bool{
		"plain function":       {"golang.org/x/net/html.Parse": true},
		"pointer method":       {"golang.org/x/net/html.(*Tokenizer).Next": true},
		"value method":         {"golang.org/x/net/html.Tokenizer.Next": true},
		"generic instantiated": {"golang.org/x/net/html.Parse[...]": true},
	} {
		a, f := fixture(fns)
		got := Check(a, []finding.Finding{f})[0]
		if got.Code == nil || got.Code.Verdict != finding.CodePresent || got.VEX != nil {
			t.Errorf("%s: code = %+v vex = %+v", name, got.Code, got.VEX)
		}
	}
}

func TestAnUnreadableTableIsUnknownNeverAbsent(t *testing.T) {
	a, f := fixture(nil)
	got := Check(a, []finding.Finding{f})[0]
	if got.Code.Verdict != finding.CodeUnknown || got.VEX != nil {
		t.Errorf("code = %+v vex = %+v", got.Code, got.VEX)
	}
}

func TestNoSymbolListIsUnknown(t *testing.T) {
	a, f := fixture(map[string]bool{"main.main": true})
	f.Symbols = nil
	got := Check(a, []finding.Finding{f})[0]
	if got.Code.Verdict != finding.CodeUnknown || got.VEX != nil {
		t.Errorf("code = %+v", got.Code)
	}
}

func TestAnExistingVEXStatementIsNeverOverwritten(t *testing.T) {
	a, f := fixture(map[string]bool{"main.main": true})
	f.VEX = &finding.VEX{Status: finding.VEXAffected, Source: "vendor"}
	got := Check(a, []finding.Finding{f})[0]
	if got.VEX.Source != "vendor" {
		t.Errorf("vex overwritten: %+v", got.VEX)
	}
}

// The standard library carries its own copy of some golang.org/x packages.
// If that copy of a vulnerable function is in the program, the finding must
// not be called absent, even though the module's own copy was removed.
func TestAVendoredStandardLibraryCopyCountsAsPresent(t *testing.T) {
	a, f := fixture(map[string]bool{"main.main": true, "vendor/golang.org/x/net/html.Parse": true})
	got := Check(a, []finding.Finding{f})[0]
	if got.Code.Verdict != finding.CodePresent || got.VEX != nil {
		t.Fatalf("code = %+v vex = %+v", got.Code, got.VEX)
	}
	if !strings.Contains(got.Code.Detail, "standard library's own copy") {
		t.Errorf("detail = %q", got.Code.Detail)
	}
}

func TestMissingBinaryLocationsCannotProveAbsence(t *testing.T) {
	a, f := fixture(map[string]bool{"main.main": true})
	a.Packages[0].Locations = nil
	got := Check(a, []finding.Finding{f})[0]
	if got.Code == nil || got.Code.Verdict != finding.CodeUnknown || got.VEX != nil {
		t.Fatalf("missing binary links produced code=%+v vex=%+v", got.Code, got.VEX)
	}
}

func TestRecheckInvalidatesStaleExclusion(t *testing.T) {
	for name, mutate := range map[string]func(*asset.Asset, *finding.Finding){
		"blank":     func(_ *asset.Asset, f *finding.Finding) { f.Symbols = []string{" "} },
		"partial":   func(a *asset.Asset, _ *finding.Finding) { a.Partial = true },
		"missing":   func(a *asset.Asset, _ *finding.Finding) { a.Binaries = nil },
		"unlinked":  func(a *asset.Asset, _ *finding.Finding) { a.Packages = nil },
		"truncated": func(a *asset.Asset, _ *finding.Finding) { a.Binaries[0].FunctionCount++ },
		"duplicate": func(a *asset.Asset, _ *finding.Finding) { a.Binaries = append(a.Binaries, a.Binaries[0]) },
		"false":     func(a *asset.Asset, _ *finding.Finding) { a.Binaries[0].Functions["main.main"] = false },
		"present": func(a *asset.Asset, f *finding.Finding) {
			a.Binaries[0].Functions = map[string]bool{f.Symbols[0]: true}
		},
	} {
		a, f := fixture(map[string]bool{"main.main": true})
		f = Check(a, []finding.Finding{f})[0]
		if !f.SupportsExclusion() {
			t.Fatal("setup")
		}
		f.Score = &finding.Score{Action: finding.ActionSuppress}
		mutate(a, &f)
		got := Check(a, []finding.Finding{f})[0]
		if got.Code.Verdict == finding.CodeAbsent || got.VEX != nil || got.Suppressed() {
			t.Error(name)
		}
	}
}
