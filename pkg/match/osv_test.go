package match

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func entry(t *testing.T, raw string) Entry {
	t.Helper()
	var e Entry
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func debianAsset(pkgName, version string) *asset.Asset {
	return &asset.Asset{
		ID:       "img",
		Platform: asset.Platform{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []asset.Package{{
			ID: "deb:" + pkgName, Name: pkgName, Version: version, Type: "deb",
			SourceName: pkgName, Origin: asset.OriginImage,
		}},
	}
}

func index(t *testing.T, entries ...Entry) *DB {
	t.Helper()
	db := &DB{byPackage: map[string][]Entry{}}
	for _, e := range entries {
		for _, aff := range e.Affected {
			db.byPackage[indexKey(aff.Package.Ecosystem, aff.Package.Name)] = append(
				db.byPackage[indexKey(aff.Package.Ecosystem, aff.Package.Name)], e)
		}
		db.noteBundle(e)
		db.Count++
	}
	return db
}

func TestAFixedVersionEndsTheAffectedRange(t *testing.T) {
	e := entry(t, `{
	  "id": "DEBIAN-CVE-2024-28085",
	  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
	  "affected": [{
	    "package": {"name": "util-linux", "ecosystem": "Debian:12"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.38.1-5+deb12u1"}]}]
	  }]
	}`)
	db := index(t, e)

	vulnerable := db.Match(debianAsset("util-linux", "2.38.1-5+b1"))
	if len(vulnerable) != 1 {
		t.Fatalf("findings = %d, want 1 for a version below the fix", len(vulnerable))
	}
	if vulnerable[0].FixedVersion != "2.38.1-5+deb12u1" {
		t.Fatalf("fixed version = %q", vulnerable[0].FixedVersion)
	}
	if vulnerable[0].RuleID != "CVE-2024-28085" {
		t.Fatalf("rule id = %q, want the CVE read out of the distro id", vulnerable[0].RuleID)
	}
	if vulnerable[0].Threat.CVSSBase != 7.8 {
		t.Fatalf("cvss = %v, want the vector scored", vulnerable[0].Threat.CVSSBase)
	}

	if patched := db.Match(debianAsset("util-linux", "2.38.1-5+deb12u3")); len(patched) != 0 {
		t.Fatalf("findings = %d on a patched version, want none: reporting fixed issues is what trains people to ignore scanners", len(patched))
	}
}

func TestAnAdvisoryForAnotherReleaseDoesNotApply(t *testing.T) {
	e := entry(t, `{
	  "id": "DEBIAN-CVE-2026-1",
	  "affected": [{
	    "package": {"name": "openssl", "ecosystem": "Debian:13"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.7-1~deb13u2"}]}]
	  }]
	}`)
	if got := index(t, e).Match(debianAsset("openssl", "3.0.20-1~deb12u2")); len(got) != 0 {
		t.Fatalf("findings = %d, want none: a trixie advisory says nothing about bookworm", len(got))
	}
}

func TestAnUnfixedAdvisoryStillReportsWithNothingToUpgradeTo(t *testing.T) {
	e := entry(t, `{
	  "id": "DEBIAN-CVE-2026-75803",
	  "affected": [{
	    "package": {"name": "openssl", "ecosystem": "Debian:12"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
	    "ecosystem_specific": {"urgency": "not yet assigned"}
	  }]
	}`)
	got := index(t, e).Match(debianAsset("openssl", "3.0.20-1~deb12u2"))
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	if got[0].FixedVersion != "" {
		t.Fatalf("fixed version = %q, want empty", got[0].FixedVersion)
	}
	if got[0].FixState != finding.FixStateUnderAnalysis {
		t.Fatalf("fix state = %q, want under_analysis for an unassessed advisory", got[0].FixState)
	}
}

func TestTheDistrosOwnAssessmentIsCarriedThrough(t *testing.T) {
	e := entry(t, `{
	  "id": "DEBIAN-CVE-2011-3374",
	  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
	  "affected": [{
	    "package": {"name": "apt", "ecosystem": "Debian:12"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
	    "ecosystem_specific": {"urgency": "unimportant"}
	  }]
	}`)
	got := index(t, e).Match(debianAsset("apt", "2.6.1"))
	if len(got) != 1 {
		t.Fatalf("findings = %d", len(got))
	}
	if got[0].Severity != finding.SeverityLow {
		t.Fatalf("severity = %q, want it floored: the vendor assessed this and decided it does not warrant an update", got[0].Severity)
	}
	if !strings.Contains(got[0].Description, "unimportant") {
		t.Fatalf("description = %q, want the assessment stated", got[0].Description)
	}
}

func TestAKnownFixSurvivesTheUrgencyTag(t *testing.T) {
	e := entry(t, `{
	  "id": "DSA-5650-1",
	  "affected": [{
	    "package": {"name": "util-linux", "ecosystem": "Debian:12"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.38.1-5+deb12u1"}]}],
	    "ecosystem_specific": {"urgency": "not yet assigned"}
	  }]
	}`)
	got := index(t, e).Match(debianAsset("util-linux", "2.38.1-5+b1"))
	if got[0].FixState != finding.FixStateFixed {
		t.Fatalf("fix state = %q, want fixed: an advisory naming the fixed version has answered the question", got[0].FixState)
	}
}

func TestAnExplicitVersionListMatches(t *testing.T) {
	e := entry(t, `{
	  "id": "DEBIAN-CVE-2016-2781",
	  "affected": [{
	    "package": {"name": "coreutils", "ecosystem": "Debian:12"},
	    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
	    "versions": ["9.1-1", "9.4-1"]
	  }]
	}`)
	if got := index(t, e).Match(debianAsset("coreutils", "9.1-1")); len(got) != 1 {
		t.Fatalf("findings = %d, want 1 from the explicit version list", len(got))
	}
}

func TestGitRangesAreIgnored(t *testing.T) {
	e := entry(t, `{
	  "id": "GHSA-x",
	  "affected": [{
	    "package": {"name": "libfoo", "ecosystem": "Debian:12"},
	    "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]
	  }]
	}`)
	if got := index(t, e).Match(debianAsset("libfoo", "1.0-1")); len(got) != 0 {
		t.Fatalf("findings = %d, want none: a commit range says nothing about a packaged version", len(got))
	}
}

func TestEcosystemsAreRequestedFromTheInventory(t *testing.T) {
	a := &asset.Asset{
		Platform: asset.Platform{Distro: "debian"},
		Packages: []asset.Package{
			{Name: "openssl", Type: "deb"},
			{Name: "lodash", Type: "npm"},
			{Name: "requests", Type: "python"},
		},
	}
	got := EcosystemsFor(a)
	want := map[Ecosystem]bool{EcoDebian: true, EcoNPM: true, EcoPyPI: true}
	if len(got) != len(want) {
		t.Fatalf("ecosystems = %v, want exactly the three in the inventory", got)
	}
	for _, e := range got {
		if !want[e] {
			t.Fatalf("unexpected ecosystem %q: a scan should download what it needs, not everything", e)
		}
	}
}
