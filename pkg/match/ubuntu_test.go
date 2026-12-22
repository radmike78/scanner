package match

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
)

func ubuntuAdvisory(id, pkg string, releases map[string]string) string {
	var parts []string
	keys := make([]string, 0, len(releases))
	for k := range releases {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rel := range keys {
		parts = append(parts, fmt.Sprintf(`{"package":{"ecosystem":"Ubuntu:%s","name":%q},
		 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}],
		 "versions":["1.0-1","1.0-2","1.0-3"],
		 "ecosystem_specific":{"binaries":[{"binary_name":%q,"binary_version":"x"}],"padding":%q}}`,
			rel, pkg, releases[rel], pkg, strings.Repeat("x", 4000)))
	}
	return fmt.Sprintf(`{"id":%q,"summary":"s","affected":[%s]}`, id, strings.Join(parts, ","))
}

func ubuntuAsset(release, pkg, version string) *asset.Asset {
	return &asset.Asset{ID: "img", Platform: asset.Platform{OS: "linux", Distro: "ubuntu", DistroVersion: release},
		Packages: []asset.Package{{ID: "deb:" + pkg, Name: pkg, Version: version, Type: "deb", SourceName: pkg, Origin: asset.OriginImage}}}
}

// Ubuntu names its releases "22.04:LTS" and keeps subscription-only fixes
// under "Pro:". An image built from the ordinary repositories is matched
// against its own release and cannot be told to install a Pro package.
func TestUbuntuAdvisoriesMatchTheImagesRelease(t *testing.T) {
	dir := t.TempDir()
	records := map[string]string{
		"UBUNTU-CVE-2026-0001.json": ubuntuAdvisory("UBUNTU-CVE-2026-0001", "openssl", map[string]string{"22.04:LTS": "1.0-3", "20.04:LTS": "1.0-9", "24.04:LTS": "1.0-2"}),
		// Fixed only for Pro subscribers on 22.04.
		"UBUNTU-CVE-2026-0002.json": ubuntuAdvisory("UBUNTU-CVE-2026-0002", "openssl", map[string]string{"Pro:22.04:LTS": "1.0-2+esm1"}),
		// Nothing to do with 22.04 at all.
		"UBUNTU-CVE-2026-0003.json": ubuntuAdvisory("UBUNTU-CVE-2026-0003", "zlib", map[string]string{"16.04:LTS": "9"}),
		// An interim release has no LTS suffix.
		"UBUNTU-CVE-2026-0004.json": ubuntuAdvisory("UBUNTU-CVE-2026-0004", "openssl", map[string]string{"23.10": "1.0-5"}),
	}
	// Enough records to cross a batch boundary, so the order they are
	// decoded in cannot matter.
	for i := 0; i < 600; i++ {
		id := fmt.Sprintf("UBUNTU-CVE-2025-%04d", i)
		records[id+".json"] = ubuntuAdvisory(id, fmt.Sprintf("pkg%d", i), map[string]string{"22.04:LTS": "2", "20.04:LTS": "3"})
	}
	if err := os.WriteFile(archivePath(dir, EcoUbuntu), []byte(zipOf(t, records, "c")), 0o600); err != nil {
		t.Fatal(err)
	}

	only, err := LoadFor(dir, []Ecosystem{EcoUbuntu}, map[Ecosystem][]string{EcoUbuntu: {"22.04"}})
	if err != nil {
		t.Fatal(err)
	}
	if only.Count != len(records) {
		t.Errorf("read %d records, want every one of %d", only.Count, len(records))
	}
	for _, key := range []string{indexKey("Ubuntu", "zlib")} {
		if len(only.byPackage[key]) != 0 {
			t.Errorf("an advisory for another release was kept under %s", key)
		}
	}
	for _, e := range only.byPackage[indexKey("Ubuntu", "openssl")] {
		for _, aff := range e.Affected {
			if aff.Package.Ecosystem != "Ubuntu:22.04:LTS" {
				t.Errorf("%s kept an entry for %s", e.ID, aff.Package.Ecosystem)
			}
			if aff.Package.Name != "openssl" || len(aff.EcosystemSpecific) != 0 || len(aff.Versions) != 0 {
				t.Errorf("%s kept more than its own part: %s, %d bytes, %d versions", e.ID, aff.Package.Name, len(aff.EcosystemSpecific), len(aff.Versions))
			}
		}
	}

	got := only.Match(ubuntuAsset("22.04", "openssl", "1.0-1"))
	if len(got) != 1 || got[0].RuleID != "UBUNTU-CVE-2026-0001" && !strings.Contains(got[0].ID, "0001") || got[0].FixedVersion != "1.0-3" {
		t.Fatalf("findings = %+v, want the 22.04 advisory with its 22.04 fix", got)
	}
	if fixed := only.Match(ubuntuAsset("22.04", "openssl", "1.0-3")); len(fixed) != 0 {
		t.Errorf("a patched package is still reported: %+v", fixed)
	}

	// The same answers when everything is loaded, and when it is loaded twice.
	all, err := Load(dir, []Ecosystem{EcoUbuntu})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(all.Match(ubuntuAsset("22.04", "openssl", "1.0-1"))); n != 1 {
		t.Errorf("with every release loaded, %d findings", n)
	}
	if got := all.Match(ubuntuAsset("23.10", "openssl", "1.0-1")); len(got) != 1 || got[0].FixedVersion != "1.0-5" {
		t.Errorf("interim release findings = %+v", got)
	}
	if got := all.Match(ubuntuAsset("20.04", "openssl", "1.0-1")); len(got) != 1 || got[0].FixedVersion != "1.0-9" {
		t.Errorf("20.04 findings = %+v", got)
	}
	again, err := LoadFor(dir, []Ecosystem{EcoUbuntu}, map[Ecosystem][]string{EcoUbuntu: {"22.04"}})
	if err != nil {
		t.Fatal(err)
	}
	if again.Content[EcoUbuntu] != only.Content[EcoUbuntu] || again.Content[EcoUbuntu] != all.Content[EcoUbuntu] || only.Content[EcoUbuntu] == "" {
		t.Error("the content digest depends on what was kept or on the order records were decoded in")
	}
	a, b := only.byPackage[indexKey("Ubuntu", "pkg300")], again.byPackage[indexKey("Ubuntu", "pkg300")]
	if len(a) != 1 || len(b) != 1 || a[0].ID != b[0].ID {
		t.Error("two loads of the same archive indexed it differently")
	}

	for eco, want := range map[string][3]string{
		"Ubuntu:22.04:LTS":     {"Ubuntu", "22.04", "yes"},
		"Ubuntu:23.10":         {"Ubuntu", "23.10", "yes"},
		"Ubuntu:Pro:22.04:LTS": {"Ubuntu", "", "no"},
		"Debian:12":            {"Debian", "12", "yes"},
		"Alpine:v3.20":         {"Alpine", "v3.20", "yes"},
		"Maven":                {"Maven", "", "yes"},
	} {
		base, rel, ok := releaseOfEcosystem(eco)
		if base != want[0] || rel != want[1] || ok != (want[2] == "yes") {
			t.Errorf("%s = %s, %s, %v", eco, base, rel, ok)
		}
	}
}

// One bad record still fails the whole load, whichever core read it.
func TestABadRecordFailsTheLoadWhenDecodedInParallel(t *testing.T) {
	dir := t.TempDir()
	records := map[string]string{}
	for i := 0; i < 700; i++ {
		id := fmt.Sprintf("UBUNTU-CVE-2025-%04d", i)
		records[id+".json"] = ubuntuAdvisory(id, "p", map[string]string{"22.04:LTS": "2"})
	}
	records["UBUNTU-CVE-2025-0650.json"] = `{"id":"","affected":[{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"p"}}]}`
	if err := os.WriteFile(archivePath(dir, EcoUbuntu), []byte(zipOf(t, records, "c")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, []Ecosystem{EcoUbuntu}); err == nil {
		t.Error("an archive with an invalid record was loaded")
	}
	records["UBUNTU-CVE-2025-0650.json"] = records["UBUNTU-CVE-2025-0001.json"]
	if err := os.WriteFile(archivePath(dir, EcoUbuntu), []byte(zipOf(t, records, "c")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, []Ecosystem{EcoUbuntu}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("a duplicate advisory was accepted: %v", err)
	}
}

func TestAMissingArchiveIsNotSilence(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(archivePath(dir, EcoUbuntu), []byte(zipOf(t, map[string]string{
		"A.json": ubuntuAdvisory("A", "p", map[string]string{"22.04:LTS": "2"})}, "c")), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []Ecosystem{EcoUbuntu, EcoMaven, EcoPyPI}
	db, err := Load(dir, want)
	if err != nil {
		t.Fatal(err)
	}
	got := db.Missing(want)
	if len(got) != 2 || got[0] != EcoMaven || got[1] != EcoPyPI {
		t.Errorf("missing = %v, want Maven and PyPI", got)
	}
	if m := db.Missing([]Ecosystem{EcoUbuntu}); len(m) != 0 {
		t.Errorf("a loaded archive is reported missing: %v", m)
	}
}
