package match

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func goAsset(module, version string) *asset.Asset {
	return &asset.Asset{
		ID:       "img",
		Platform: asset.Platform{OS: "linux"},
		Packages: []asset.Package{{ID: "golang:" + module + ":" + version, Name: module, Version: version, Type: "golang"}},
	}
}

func TestAGoAdvisoryCarriesItsVulnerableFunctions(t *testing.T) {
	e := entry(t, `{"id":"GO-2024-0001","aliases":["CVE-2024-0001","GHSA-aaaa-bbbb-cccc"],
	  "database_specific":{"cwe_ids":["CWE-400"]},
	  "references":[{"type":"EVIDENCE","url":"https://example.com/poc"},{"type":"WEB","url":"https://example.com/blog"}],
	  "affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/net"},
	    "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.23.0"}]}],
	    "ecosystem_specific":{"imports":[{"path":"golang.org/x/net/html","symbols":["Parse","Tokenizer.Next"]}]}}]}`)
	got := index(t, e).Match(goAsset("golang.org/x/net", "v0.20.0"))
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}
	f := got[0]
	if f.RuleID != "CVE-2024-0001" || f.FixedVersion != "0.23.0" {
		t.Errorf("rule/fix = %s/%s", f.RuleID, f.FixedVersion)
	}
	want := []string{"golang.org/x/net/html.Parse", "golang.org/x/net/html.(*Tokenizer).Next"}
	if len(f.Symbols) != 2 || f.Symbols[0] != want[0] || f.Symbols[1] != want[1] {
		t.Errorf("symbols = %v, want %v", f.Symbols, want)
	}
	if len(f.Weaknesses) != 1 || f.Weaknesses[0] != "CWE-400" {
		t.Errorf("weaknesses = %v", f.Weaknesses)
	}
	if len(f.Threat.ExploitRefs) != 1 {
		t.Errorf("exploit refs = %v: only the EVIDENCE reference is an exploit", f.Threat.ExploitRefs)
	}
	if eco := EcosystemsFor(goAsset("x", "v1")); len(eco) != 1 || eco[0] != EcoGo {
		t.Errorf("ecosystems = %v", eco)
	}
}

func TestAMaliciousPackageIsASupplyChainFindingWithNoUpgrade(t *testing.T) {
	e := entry(t, `{"id":"MAL-2025-1234","affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"versions":["1.0.1"]}]}`)
	a := &asset.Asset{ID: "img", Packages: []asset.Package{{ID: "npm:evil-pkg:1.0.1", Name: "evil-pkg", Version: "1.0.1", Type: "npm"}}}
	got := index(t, e).Match(a)
	if len(got) != 1 {
		t.Fatalf("got %d", len(got))
	}
	f := got[0]
	if f.Category != finding.CategorySupplyChain || f.Severity != finding.SeverityCritical || f.FixedVersion != "" {
		t.Errorf("malicious package reported as %s/%s fix %q", f.Category, f.Severity, f.FixedVersion)
	}
}

func TestExploitHostsAreRecognisedByHostOnly(t *testing.T) {
	for url, want := range map[string]bool{
		"https://www.exploit-db.com/exploits/51234":          true,
		"https://packetstormsecurity.com/files/1/x.html":     true,
		"https://example.com/?ref=exploit-db.com":            false,
		"https://exploit-db.com.attacker.example/exploits/1": false,
		"https://github.com/someone/CVE-2024-0001-poc":       false,
	} {
		if IsExploitHost(url) != want {
			t.Errorf("IsExploitHost(%q) = %v, want %v", url, !want, want)
		}
	}
}

// The Debian records list affected versions explicitly and also carry the
// range with the fix. Both must be read: the list says "affected", the range
// says what to upgrade to. Reading only the list reported every fixable
// Debian CVE as having no fix.
func TestAListedVersionStillGetsTheFixFromTheRange(t *testing.T) {
	e := entry(t, `{"id":"DEBIAN-CVE-2023-5678","affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},
	  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.13-1~deb12u1"}]}],
	  "versions":["3.0.11-1~deb12u2","3.0.12-1"],"ecosystem_specific":{"urgency":"not yet assigned"}}]}`)
	got := index(t, e).Match(debianAsset("openssl", "3.0.11-1~deb12u2"))
	if len(got) != 1 {
		t.Fatalf("got %d findings", len(got))
	}
	if got[0].FixedVersion != "3.0.13-1~deb12u1" || got[0].FixState != finding.FixStateFixed {
		t.Errorf("fix = %q state %s, want 3.0.13-1~deb12u1 fixed", got[0].FixedVersion, got[0].FixState)
	}
}

// Debian files advisories under the source package. libc6 is built from
// glibc, so the glibc advisory must find it, and must report it as libc6,
// the package that is actually installed. Krino used to look advisories up
// by the installed package's name, which silently missed every package
// whose name differs from its source: on one real image, all of glibc,
// gnutls, perl and systemd.
func TestDistroAdvisoriesAreFoundThroughTheSourcePackage(t *testing.T) {
	e := entry(t, `{"id":"DEBIAN-CVE-2099-0001","affected":[{"package":{"name":"glibc","ecosystem":"Debian:12"},
	  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u4"}]}]}]}`)
	a := &asset.Asset{ID: "img", Platform: asset.Platform{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []asset.Package{
			{ID: "deb:libc6:2.36-9+deb12u3", Name: "libc6", Version: "2.36-9+deb12u3", Type: "deb", SourceName: "glibc", SourceVersion: "2.36-9+deb12u3"},
			{ID: "deb:libc-bin:2.36-9+deb12u3", Name: "libc-bin", Version: "2.36-9+deb12u3", Type: "deb", SourceName: "glibc", SourceVersion: "2.36-9+deb12u3"},
			// A binNMU: the binary version carries +b1, the source version
			// does not, and the advisory's range is in source versions.
			{ID: "deb:libfoo:1.0-1+b1", Name: "libfoo", Version: "1.0-1+b1", Type: "deb", SourceName: "glibc", SourceVersion: "2.36-9+deb12u4"},
		}}
	got := index(t, e).Match(a)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want libc6 and libc-bin (and not the package whose source is already fixed): %+v", len(got), got)
	}
	for _, f := range got {
		if f.Package.Name != "libc6" && f.Package.Name != "libc-bin" {
			t.Errorf("reported against %s", f.Package.Name)
		}
		if f.FixedVersion != "2.36-9+deb12u4" {
			t.Errorf("%s fix = %q", f.Package.Name, f.FixedVersion)
		}
	}
}

// Debian publishes a flaw once per CVE and again inside the security
// advisory (DSA) that fixed it. The advisory must not be counted again when
// every CVE it covers is already reported, and must be kept when it covers
// one that is not.
func TestASecurityAdvisoryDoesNotCountItsCVEsTwice(t *testing.T) {
	cve := func(id string) Entry {
		return entry(t, `{"id":"DEBIAN-`+id+`","affected":[{"package":{"name":"glibc","ecosystem":"Debian:12"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u4"}]}]}]}`)
	}
	dsa := func(id string, cves string) Entry {
		return entry(t, `{"id":"`+id+`","upstream":[`+cves+`],"affected":[{"package":{"name":"glibc","ecosystem":"Debian:12"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u4"}]}]}]}`)
	}
	a := &asset.Asset{ID: "img", Platform: asset.Platform{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []asset.Package{{ID: "deb:libc6", Name: "libc6", Version: "2.36-9+deb12u3", Type: "deb", SourceName: "glibc"}}}
	got := index(t,
		cve("CVE-2023-6246"), cve("CVE-2023-6779"),
		dsa("DSA-5611-1", `"CVE-2023-6246","CVE-2023-6779","DEBIAN-CVE-2023-6246"`),
		dsa("DSA-9999-1", `"CVE-2023-6246","CVE-2099-0001"`),
	).Match(a)
	var ids []string
	for _, f := range got {
		ids = append(ids, f.RuleID)
	}
	want := "CVE-2023-6246,CVE-2023-6779,DSA-9999-1"
	if strings.Join(ids, ",") != want {
		t.Errorf("findings = %v, want %s: DSA-5611-1 only repeats CVEs already reported", ids, want)
	}
}

// An Ubuntu notice is written once for every release it was issued for, so
// it names CVEs that do not apply to the release at hand. Canonical's
// per-CVE records say which do, and the notice adds nothing to them. A
// notice that names no CVE is an advisory in its own right and is kept.
func TestAnUbuntuNoticeDoesNotRepeatItsCVEs(t *testing.T) {
	rec := func(id, upstream string) Entry {
		return entry(t, `{"id":"`+id+`","upstream":[`+upstream+`],"affected":[{"package":{"name":"perl","ecosystem":"Ubuntu:22.04:LTS"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.34.0-3ubuntu1.12"}]}]}]}`)
	}
	a := &asset.Asset{ID: "img", Platform: asset.Platform{OS: "linux", Distro: "ubuntu", DistroVersion: "22.04"},
		Packages: []asset.Package{{ID: "deb:perl-base", Name: "perl-base", Version: "5.34.0-3ubuntu1.11", Type: "deb", SourceName: "perl"}}}
	got := index(t,
		rec("UBUNTU-CVE-2026-148636", `"CVE-2026-148636"`),
		// Names a CVE Canonical has no record of for this release.
		rec("USN-9806-1", `"CVE-2025-15649","CVE-2026-148636","UBUNTU-CVE-2026-148636"`),
		rec("USN-7412-2", ``),
		// None of its CVEs is reported here, so it is all there is.
		rec("USN-1111-1", `"CVE-2020-0001"`),
	).Match(a)
	var ids []string
	for _, f := range got {
		ids = append(ids, f.RuleID)
	}
	if want := "CVE-2026-148636,USN-1111-1,USN-7412-2"; strings.Join(ids, ",") != want {
		t.Errorf("findings = %v, want %s", ids, want)
	}
}
