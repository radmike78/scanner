package rebase

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func img(ref string, pkgs ...asset.Package) *asset.Asset {
	return &asset.Asset{
		ID:       asset.NewID(asset.KindContainerImage, ref),
		Kind:     asset.KindContainerImage,
		Source:   asset.Source{Reference: ref, Digest: "sha256:" + ref},
		Packages: pkgs,
	}
}

func pkg(name, version string) asset.Package {
	return asset.Package{ID: "deb:" + name, Name: name, Version: version, Type: "deb"}
}

func f(rule, pkgName string, action finding.Action) finding.Finding {
	return finding.Finding{
		RuleID:  rule,
		Package: &finding.PackageRef{Name: pkgName},
		Score:   &finding.Score{Action: action, Value: 50},
	}
}

func TestARebuildThatOnlyFixesIsWorthTaking(t *testing.T) {
	current := img("app:old", pkg("openssl", "3.0.11-1"), pkg("dpkg", "1.21.22"))
	candidate := img("app:new", pkg("openssl", "3.0.20-1"), pkg("dpkg", "1.21.23"))

	r := Compare(current, candidate,
		[]finding.Finding{f("CVE-1", "openssl", finding.ActionSchedule), f("CVE-2", "dpkg", finding.ActionSchedule)},
		nil)

	if len(r.Clears) != 2 || len(r.Introduces) != 0 {
		t.Fatalf("clears=%d introduces=%d", len(r.Clears), len(r.Introduces))
	}
	ok, why := r.Worthwhile()
	if !ok {
		t.Fatalf("not worthwhile: %s", why)
	}
	if len(r.PackagesChanged) != 2 {
		t.Fatalf("packages changed = %+v, want both versions reported for a reviewer", r.PackagesChanged)
	}
}

func TestARebuildThatTradesFourFindingsForSixIsNot(t *testing.T) {
	current := img("app:old", pkg("openssl", "3.0.11-1"))
	candidate := img("app:new", pkg("openssl", "3.0.20-1"), pkg("libnew", "1.0"))

	r := Compare(current, candidate,
		[]finding.Finding{f("CVE-1", "openssl", finding.ActionSchedule)},
		[]finding.Finding{
			f("CVE-9", "libnew", finding.ActionSchedule),
			f("CVE-10", "libnew", finding.ActionSchedule),
		})

	ok, why := r.Worthwhile()
	if ok {
		t.Fatal("a rebuild that introduces more than it clears was recommended")
	}
	if !strings.Contains(why, "introduces") {
		t.Fatalf("reason = %q", why)
	}
	if len(r.PackagesAdded) != 1 || r.PackagesAdded[0] != "deb/libnew" {
		t.Fatalf("added packages = %v, want the new one named", r.PackagesAdded)
	}
}

func TestTheUrgentLaneDecidesEvenWhenTheTotalsLookGood(t *testing.T) {
	// Twenty monitored findings cleared, one act-now finding introduced. The
	// totals say yes; the thing that matters says no.
	var cleared []finding.Finding
	for i := 0; i < 20; i++ {
		cleared = append(cleared, f("CVE-old-"+string(rune('a'+i)), "oldpkg", finding.ActionMonitor))
	}
	r := Compare(img("app:old", pkg("oldpkg", "1.0")), img("app:new", pkg("newpkg", "2.0")),
		cleared,
		[]finding.Finding{f("CVE-new", "newpkg", finding.ActionAct)})

	ok, why := r.Worthwhile()
	if ok {
		t.Fatalf("recommended a rebuild that makes the urgent lane worse: %s", why)
	}
	if !strings.Contains(why, "urgent lane") {
		t.Fatalf("reason = %q, want the urgent lane named", why)
	}
}

func TestARebuildThatChangesNothingSaysSo(t *testing.T) {
	same := []finding.Finding{f("CVE-1", "openssl", finding.ActionSchedule)}
	r := Compare(img("app:old", pkg("openssl", "3.0.11-1")), img("app:new", pkg("openssl", "3.0.11-1")), same, same)

	if len(r.Clears) != 0 || len(r.Carried) != 1 {
		t.Fatalf("clears=%d carried=%d", len(r.Clears), len(r.Carried))
	}
	ok, why := r.Worthwhile()
	if ok || !strings.Contains(why, "buys nothing") {
		t.Fatalf("verdict = %v %q, want an explicit no", ok, why)
	}
}

func TestARemovedPackageTakesItsFindingsPermanently(t *testing.T) {
	r := Compare(
		img("app:old", pkg("openssl", "3.0.11-1"), pkg("curl", "7.88")),
		img("app:new", pkg("openssl", "3.0.20-1")),
		[]finding.Finding{f("CVE-1", "curl", finding.ActionSchedule)},
		nil)

	if len(r.PackagesRemoved) != 1 || r.PackagesRemoved[0] != "deb/curl" {
		t.Fatalf("removed = %v", r.PackagesRemoved)
	}
	if len(r.Clears) != 1 {
		t.Fatalf("clears = %d, want the finding on the removed package", len(r.Clears))
	}
}

func TestFindingsAreMatchedAcrossImagesDespiteDifferentAssetIDs(t *testing.T) {
	// The two images have different ids by construction, so comparing by
	// finding key would report everything as both cleared and introduced.
	current := f("CVE-1", "openssl", finding.ActionSchedule)
	current.Asset = "container_image:sha256:aaa"
	candidate := f("CVE-1", "openssl", finding.ActionSchedule)
	candidate.Asset = "container_image:sha256:bbb"

	r := Compare(img("app:old", pkg("openssl", "3.0.11-1")), img("app:new", pkg("openssl", "3.0.11-1")),
		[]finding.Finding{current}, []finding.Finding{candidate})

	if len(r.Clears) != 0 || len(r.Introduces) != 0 || len(r.Carried) != 1 {
		t.Fatalf("clears=%d introduces=%d carried=%d, want the same finding recognised across both images",
			len(r.Clears), len(r.Introduces), len(r.Carried))
	}
}

func TestClearedFindingsAreOrderedByWhatMattersMost(t *testing.T) {
	low := f("CVE-low", "a", finding.ActionMonitor)
	low.Score.Value = 10
	high := f("CVE-high", "b", finding.ActionAct)
	high.Score.Value = 90

	r := Compare(img("app:old", pkg("a", "1"), pkg("b", "1")), img("app:new"),
		[]finding.Finding{low, high}, nil)

	if r.Clears[0].RuleID != "CVE-high" {
		t.Fatalf("first cleared = %q, want the highest-ranked", r.Clears[0].RuleID)
	}
}
