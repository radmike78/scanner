package match

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

func rhsa(id, eco, name, fixed string, cves ...string) string {
	q := `"` + strings.Join(cves, `","`) + `"`
	if len(cves) == 0 {
		q = ""
	}
	return fmt.Sprintf(`{"id":%q,"upstream":[%s],"summary":"s","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"affected":[{"package":{"name":%q,"ecosystem":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`,
		id, q, name, eco, fixed)
}

func rpmAsset(distro, version string, contentSets []string, pkgs ...asset.Package) *asset.Asset {
	for i := range pkgs {
		pkgs[i].Type = "rpm"
		pkgs[i].ID = "rpm:" + pkgs[i].Name
	}
	return &asset.Asset{ID: "img", Platform: asset.Platform{OS: "linux", Distro: distro, DistroVersion: version, ContentSets: contentSets}, Packages: pkgs}
}

func rules(fs []finding.Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.RuleID+"@"+f.Package.Name+"→"+f.FixedVersion)
	}
	sort.Strings(s)
	return strings.Join(s, " ")
}

// Red Hat advisories are per product. An installed package is judged only
// by the products its repositories belong to.
func TestRedHatAdvisoriesAreScopedToTheImagesProducts(t *testing.T) {
	db := index(t,
		entry(t, rhsa("RHSA-2024:1", "Red Hat:enterprise_linux:9::baseos", "openssl-libs", "1:3.0.7-28.el9", "CVE-2024-0001", "CVE-2024-0002")),
		entry(t, rhsa("RHSA-2024:2", "Red Hat:enterprise_linux:8::baseos", "openssl-libs", "1:3.0.7-99.el8", "CVE-2024-0003")),
		entry(t, rhsa("RHSA-2024:3", "Red Hat:openshift:4.16::el9", "openshift-clients", "4.16.5-1.el9", "CVE-2024-0004")),
		entry(t, rhsa("RHSA-2024:4", "Red Hat:rhel_eus:9.2::baseos", "openssl-libs", "1:3.0.7-99.el9_2", "CVE-2024-0005")),
		entry(t, rhsa("RHBA-2024:5", "Red Hat:enterprise_linux:9::baseos", "openssl-libs", "1:3.0.7-30.el9")),
	)
	db.repoCPE = map[string][]string{
		"rhel-9-for-x86_64-baseos-rpms":     {"cpe:/o:redhat:enterprise_linux:9::baseos", "cpe:/a:redhat:enterprise_linux:9::baseos"},
		"rhocp-4.16-for-rhel-9-x86_64-rpms": {"cpe:/a:redhat:openshift:4.16::el9"},
	}
	a := rpmAsset("rhel", "9.4", []string{"rhel-9-for-x86_64-baseos-rpms", "rhocp-4.16-for-rhel-9-x86_64-rpms"},
		asset.Package{Name: "openssl-libs", Version: "1:3.0.7-27.el9"},
		asset.Package{Name: "openshift-clients", Version: "4.16.2-1.el9"})
	got := rules(db.Match(a))
	want := "CVE-2024-0001@openssl-libs→1:3.0.7-28.el9 CVE-2024-0002@openssl-libs→1:3.0.7-28.el9 CVE-2024-0004@openshift-clients→4.16.5-1.el9"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if gaps := db.Coverage(a); len(gaps) != 0 {
		t.Errorf("gaps: %v", gaps)
	}

	// Without the OpenShift repository recorded, the OpenShift advisory does
	// not apply, and without any record the image is matched against core
	// RHEL only, and says so.
	a.Platform.ContentSets = nil
	if got := rules(db.Match(a)); strings.Contains(got, "CVE-2024-0004") || !strings.Contains(got, "CVE-2024-0001") {
		t.Errorf("fallback: %s", got)
	}
	if gaps := db.Coverage(a); len(gaps) != 1 || !strings.Contains(gaps[0], "not checked against their own advisories") {
		t.Errorf("fallback gaps: %v", gaps)
	}
}

// One CVE in a multi-CVE advisory does not inherit the advisory's worst
// score; a single-CVE advisory's score is that CVE's.
func TestAdvisoryScoresAreNotSpreadAcrossCVEs(t *testing.T) {
	db := index(t,
		entry(t, rhsa("RHSA-1", "Red Hat:enterprise_linux:9::baseos", "a", "1.1-1.el9", "CVE-1", "CVE-2")),
		entry(t, rhsa("RHSA-2", "Red Hat:enterprise_linux:9::baseos", "b", "1.1-1.el9", "CVE-3")))
	a := rpmAsset("rhel", "9.4", nil, asset.Package{Name: "a", Version: "1.0-1.el9"}, asset.Package{Name: "b", Version: "1.0-1.el9"})
	for _, f := range db.Match(a) {
		multi := f.Package.Name == "a"
		if multi != (f.Severity == finding.SeverityUnknown) || multi == (f.Threat.CVSSVector != "") {
			t.Errorf("%s on %s: severity %s vector %q", f.RuleID, f.Package.Name, f.Severity, f.Threat.CVSSVector)
		}
	}
}

// A module stream's fix says nothing about the plain package, and the
// latest of several fixes for one CVE is the one to upgrade to.
func TestModuleStreamsAndRepeatedFixes(t *testing.T) {
	db := index(t,
		entry(t, rhsa("RHSA-1", "Red Hat:enterprise_linux:8::appstream", "nodejs", "1:20.11.1-1.module+el8.9.0+21380+12032667", "CVE-9")),
		entry(t, rhsa("RHSA-2", "Red Hat:enterprise_linux:8::appstream", "nodejs", "1:20.11.1-1.el8", "CVE-8")),
		entry(t, rhsa("RHSA-3", "Red Hat:enterprise_linux:8::appstream", "curl", "7.61.1-30.el8", "CVE-7")),
		entry(t, rhsa("RHSA-4", "Red Hat:enterprise_linux:8::appstream", "curl", "7.61.1-34.el8", "CVE-7")),
	)
	a := rpmAsset("rhel", "8.10", nil,
		asset.Package{Name: "nodejs", Version: "1:20.10.0-1.module+el8.9.0+20473+c4e3d824"},
		asset.Package{Name: "curl", Version: "7.61.1-25.el8"})
	if got := rules(db.Match(a)); got != "CVE-7@curl→7.61.1-34.el8 CVE-9@nodejs→1:20.11.1-1.module+el8.9.0+21380+12032667" {
		t.Fatal(got)
	}
}

func TestRebuildsAndSUSE(t *testing.T) {
	db := index(t,
		entry(t, rhsa("ALSA-1", "AlmaLinux:9", "glibc", "2.34-100.el9_4.2", "CVE-1")),
		entry(t, rhsa("ALSA-2", "AlmaLinux:8", "glibc", "2.28-999.el8", "CVE-2")),
		entry(t, rhsa("SUSE-SU-1", "SUSE:Linux Enterprise Module for Basesystem 15 SP6", "libopenssl3", "3.1.4-150600.5.10.1", "CVE-3")),
		entry(t, rhsa("SUSE-SU-2", "SUSE:Linux Enterprise Server 15 SP5", "libopenssl3", "3.1.4-150600.5.99.1", "CVE-4")),
		entry(t, rhsa("SUSE-SU-3", "SUSE:Linux Enterprise Server 15 SP6-LTSS", "libopenssl3", "3.1.4-150600.5.99.1", "CVE-5")),
		entry(t, rhsa("SUSE-SU-4", "SUSE:Linux Enterprise Live Patching 15 SP6", "libopenssl3", "3.1.4-150600.5.99.1", "CVE-6")),
		entry(t, rhsa("SUSE-SU-5", "SUSE:Linux Enterprise Micro 5.5", "libopenssl3", "3.1.4-150600.5.99.1", "CVE-7")),
	)
	alma := rpmAsset("almalinux", "9.4", nil, asset.Package{Name: "glibc", Version: "2.34-100.el9_4"})
	if got := rules(db.Match(alma)); got != "CVE-1@glibc→2.34-100.el9_4.2" {
		t.Errorf("alma: %s", got)
	}
	sle := rpmAsset("sles", "15.6", nil, asset.Package{Name: "libopenssl3", Version: "3.1.4-150600.5.7.1"})
	// A service pack past general support gets its fixes only through
	// LTSS; the flaw is reported, with that fix.
	if got := rules(db.Match(sle)); got != "CVE-3@libopenssl3→3.1.4-150600.5.10.1 CVE-5@libopenssl3→3.1.4-150600.5.99.1" {
		t.Errorf("sles: %s", got)
	}
}

func TestUncoveredRPMDistrosAreGaps(t *testing.T) {
	db := index(t)
	for _, c := range []struct{ distro, ver, want string }{
		{"photon", "5.0", "not checked"},
		{"fedora", "43", "lower bound"},
		{"centos", "9", "approximate"},
		{"rhel", "", "could not be determined"},
	} {
		a := rpmAsset(c.distro, c.ver, nil, asset.Package{Name: "bash", Version: "5.1-1"})
		gaps := db.Coverage(a)
		if len(gaps) != 1 || !strings.Contains(gaps[0], c.want) {
			t.Errorf("%s %s: %v", c.distro, c.ver, gaps)
		}
	}
	if ecos := EcosystemsFor(rpmAsset("opensuse-leap", "15.6", nil, asset.Package{Name: "bash", Version: "5"})); len(ecos) != 2 {
		t.Errorf("leap ecosystems %v", ecos)
	}
}

// A library the distribution installed is matched through the
// distribution's advisories, not upstream's.
func TestManagedLanguagePackagesAreLeftToTheDistro(t *testing.T) {
	db := index(t, entry(t, `{"id":"GHSA-x","aliases":["CVE-2024-6345"],"affected":[{"package":{"name":"setuptools","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"70.0.0"}]}]}]}`))
	a := &asset.Asset{ID: "img", Platform: asset.Platform{Distro: "rhel", DistroVersion: "9.4"}, Packages: []asset.Package{
		{ID: "py:setuptools", Name: "setuptools", Version: "53.0.0", Type: "python", ManagedBy: "rpm:python3-setuptools"},
		{ID: "py:setuptools2", Name: "setuptools", Version: "53.0.0", Type: "python"},
	}}
	fs := db.Match(a)
	if len(fs) != 1 || fs[0].Package.PackageID != "py:setuptools2" {
		t.Fatalf("findings: %v", rules(fs))
	}
}

// Red Hat names the binaries a flaw is in. A binary built from the same
// source that Red Hat left out is not reported, as it is not in Red Hat's
// own definitions.
func TestRedHatAdvisoriesCoverTheBinariesTheyName(t *testing.T) {
	db := index(t, entry(t, rhsa("RHSA-2026:2786", "Red Hat:enterprise_linux:9::baseos", "glibc", "0:2.34-231.el9_7.10", "CVE-2025-15281")))
	a := rpmAsset("rhel", "9.4", nil,
		asset.Package{Name: "glibc", Version: "2.34-100.el9", SourceName: "glibc"},
		asset.Package{Name: "glibc-common", Version: "2.34-100.el9", SourceName: "glibc"})
	if got := rules(db.Match(a)); got != "CVE-2025-15281@glibc→0:2.34-231.el9_7.10" {
		t.Fatal(got)
	}
	// vim-minimal alone, from the source an advisory names: not reported.
	db = index(t, entry(t, rhsa("RHSA-2026:66366", "Red Hat:enterprise_linux:9::baseos", "vim", "2:8.2.2637-26.el9_8.21", "CVE-2026-28420")))
	a = rpmAsset("rhel", "9.4", nil, asset.Package{Name: "vim-minimal", Version: "2:8.2.2637-20.el9_1", SourceName: "vim"})
	if got := rules(db.Match(a)); got != "" {
		t.Fatal(got)
	}
}

// A distribution that names only the source in an advisory still has its
// other binaries from that source covered.
func TestAdvisoriesNamingOnlyTheSourcePackage(t *testing.T) {
	db := index(t, entry(t, rhsa("ALSA-2026:2786", "AlmaLinux:9", "glibc", "0:2.34-231.el9_7.10", "CVE-2025-15281")))
	a := rpmAsset("almalinux", "9.4", nil,
		asset.Package{Name: "glibc", Version: "2.34-100.el9", SourceName: "glibc"},
		asset.Package{Name: "glibc-common", Version: "2.34-100.el9", SourceName: "glibc"},
		asset.Package{Name: "glibc-common", Version: "2.34-240.el9_9", SourceName: "glibc"})
	a.Packages[2].ID = "rpm:glibc-common-new"
	if got := rules(db.Match(a)); got != "CVE-2025-15281@glibc-common→0:2.34-231.el9_7.10 CVE-2025-15281@glibc→0:2.34-231.el9_7.10" {
		t.Fatal(got)
	}
}

// Rocky's own advisory decides a CVE it covers; Red Hat's fills only CVEs
// Rocky's feed does not mention.
func TestRebuildsFallBackToRedHatForCVEsTheirFeedLacks(t *testing.T) {
	db := index(t,
		entry(t, rhsa("RLSA-1", "Rocky Linux:9", "curl", "7.76.1-26.el9_3.2", "CVE-A")),
		entry(t, rhsa("RHSA-1", "Red Hat:enterprise_linux:9::baseos", "curl", "7.76.1-29.el9_4", "CVE-A", "CVE-B")),
		entry(t, rhsa("RHSA-2", "Red Hat:openshift:4.16::el9", "curl", "7.76.1-99.el9", "CVE-C")),
	)
	a := rpmAsset("rocky", "9.3", nil, asset.Package{Name: "curl", SourceName: "curl", Version: "7.76.1-26.el9_3.2.0.1"})
	if got := rules(db.Match(a)); got != "CVE-B@curl→7.76.1-29.el9_4" {
		t.Fatal(got)
	}
}

// SUSE builds the shared compiler runtime from its newest compiler only,
// and names that compiler in the advisory. A runtime built from an older
// compiler is fixed by it; that older compiler's own packages are not.
func TestSUSECompilerRuntimeIsFixedByALaterCompiler(t *testing.T) {
	gcc16 := entry(t, `{"id":"SUSE-SU-2026:5694-1","summary":"Security update for gcc16","upstream":["CVE-2026-114690"],"affected":[
		{"package":{"name":"gcc16","ecosystem":"SUSE:Linux Enterprise Server 15 SP5"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"16.2.0+git9497-150000.1.6.1"}]}]}]}`)
	db := index(t, gcc16)
	a := rpmAsset("sles", "15.5", nil,
		asset.Package{Name: "libgcc_s1", SourceName: "gcc14", Version: "14.2.0+git10526-150000.1.6.1"},
		asset.Package{Name: "gcc14", SourceName: "gcc14", Version: "14.2.0+git10526-150000.1.6.1"},
		asset.Package{Name: "cpp14", SourceName: "gcc14", Version: "14.2.0+git10526-150000.1.6.1"},
		asset.Package{Name: "libstdc++6", SourceName: "gcc16", Version: "16.2.0+git9497-150000.1.6.1"},
		asset.Package{Name: "libz1", SourceName: "zlib", Version: "1.2.13-150500.4.3.1"})
	if got := rules(db.Match(a)); got != "CVE-2026-114690@libgcc_s1→16.2.0+git9497-150000.1.6.1" {
		t.Fatal(got)
	}
	// Other distributions do not build their runtime this way.
	a = rpmAsset("rhel", "9.4", nil, asset.Package{Name: "libgcc", SourceName: "gcc14", Version: "14.2.0-1.el9"})
	if got := sourceNames(a.Packages[0], string(EcoRedHat)); len(got) != 1 || got[0] != "gcc14" {
		t.Fatal(got)
	}
}

// A package shipped with a SUSE update does not inherit the flaws of the
// update's subject.
func TestSUSETitlesNameThePackagesFixed(t *testing.T) {
	curl := entry(t, `{"id":"SUSE-SU-2025:03268-1","summary":"Security update for curl","upstream":["CVE-2025-10148"],"affected":[
		{"package":{"name":"brotli","ecosystem":"SUSE:Linux Enterprise Server 15 SP5"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.7-150200.3.5.1"}]}]},
		{"package":{"name":"curl","ecosystem":"SUSE:Linux Enterprise Server 15 SP5"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.0.1-150400.5.62.1"}]}]}]}`)
	boost := entry(t, `{"id":"SUSE-SU-2025:02536-1","summary":"Security update for boost","upstream":["CVE-2016-9840"],"affected":[
		{"package":{"name":"boost-base","ecosystem":"SUSE:Linux Enterprise Server 15 SP5-LTSS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.66.0-150200.12.7.1"}]}]}]}`)
	kernel := entry(t, `{"id":"SUSE-SU-2025:1","summary":"Security update for the Linux Kernel","upstream":["CVE-2025-1"],"affected":[
		{"package":{"name":"kernel-default","ecosystem":"SUSE:Linux Enterprise Server 15 SP5"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.14.21-150500.55.100.1"}]}]}]}`)
	db := index(t, curl, kernel, boost)
	a := rpmAsset("sles", "15.5", nil,
		asset.Package{Name: "libbrotlicommon1", SourceName: "brotli", Version: "1.0.7-3.3.1"},
		asset.Package{Name: "libcurl4", SourceName: "curl", Version: "8.0.1-150400.5.59.1"},
		asset.Package{Name: "kernel-default", SourceName: "kernel-default", Version: "5.14.21-150500.55.80.1"},
		asset.Package{Name: "boost-license1_66_0", SourceName: "boost-base", Version: "1.66.0-12.3.1"})
	if got := rules(db.Match(a)); got != "CVE-2016-9840@boost-license1_66_0→1.66.0-150200.12.7.1 CVE-2025-10148@libcurl4→8.0.1-150400.5.62.1 CVE-2025-1@kernel-default→5.14.21-150500.55.100.1" {
		t.Fatal(got)
	}
}

// Amazon, Oracle and Fedora advisories come from their repositories and
// apply to their own release only.
func TestRepositoryAdvisoriesAreScopedToTheRelease(t *testing.T) {
	db := index(t,
		entry(t, rhsa("ALAS2023-2024-1", "Amazon Linux:2023", "openssl-libs", "1:3.0.8-1.amzn2023.0.12", "CVE-1")),
		entry(t, rhsa("ALAS2-2024-1", "Amazon Linux:2", "openssl-libs", "1:3.0.8-1.amzn2.0.99", "CVE-2")),
		entry(t, rhsa("ELSA-2024-1", "Oracle Linux:9", "glibc", "2.34-100.0.1.el9_4.2", "CVE-3")),
		entry(t, rhsa("FEDORA-2026-1", "Fedora:43", "curl", "8.15.0-3.fc43", "CVE-4")),
		entry(t, rhsa("FEDORA-2026-2", "Fedora:42", "curl", "8.15.0-9.fc42", "CVE-5")),
	)
	cases := []struct {
		a    *asset.Asset
		want string
	}{
		{rpmAsset("amzn", "2023", nil, asset.Package{Name: "openssl-libs", SourceName: "openssl", Version: "1:3.0.8-1.amzn2023.0.11"}), "CVE-1@openssl-libs→1:3.0.8-1.amzn2023.0.12"},
		{rpmAsset("ol", "9.4", nil, asset.Package{Name: "glibc-common", SourceName: "glibc", Version: "2.34-100.0.1.el9_4"}), "CVE-3@glibc-common→2.34-100.0.1.el9_4.2"},
		{rpmAsset("fedora", "43", nil, asset.Package{Name: "libcurl", SourceName: "curl", Version: "8.15.0-2.fc43"}), "CVE-4@libcurl→8.15.0-3.fc43"},
	}
	for _, c := range cases {
		if got := rules(db.Match(c.a)); got != c.want {
			t.Errorf("%s %s: %s", c.a.Platform.Distro, c.a.Platform.DistroVersion, got)
		}
	}
	if eco := EcosystemsFor(cases[0].a); len(eco) != 1 || eco[0] != "Amazon Linux:2023" {
		t.Errorf("ecosystems %v", eco)
	}
}

// A FIPS (epoch 10) or Ksplice (epoch 2) build's fix is not a fix for
// the regular build.
func TestFIPSBuildsAreKeptApart(t *testing.T) {
	db := index(t,
		entry(t, rhsa("ELSA-2024-12675", "Oracle Linux:9", "openssl-libs", "10:3.0.7-28.0.1.el9_4_fips", "CVE-1")),
		entry(t, rhsa("ELSA-2024-2", "Oracle Linux:9", "openssl-libs", "1:3.5.10-1.0.1.el9_9", "CVE-2")),
		entry(t, rhsa("ELSA-2023-12873", "Oracle Linux:9", "openssl-libs", "2:3.0.7-1.ksplice1.el9_2.7", "CVE-3")))
	a := rpmAsset("ol", "9.9", nil, asset.Package{Name: "openssl-libs", SourceName: "openssl", Version: "1:3.5.9-1.0.1.el9_9"})
	if got := rules(db.Match(a)); got != "CVE-2@openssl-libs→1:3.5.10-1.0.1.el9_9" {
		t.Fatal(got)
	}
}
