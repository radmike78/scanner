package report

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

const sampleDISM = `[{"PackageName":"Package_for_KB000001~31bf3856ad364e35~amd64~~1.0.1.2","PackageState":"Installed"},{"PackageName":"Package_for_KB000002~31bf3856ad364e35~amd64~~1.0.1.1","PackageState":"Superseded"}]`
const sampleDeb = "sample:amd64\t1:2.3+dfsg-4~deb12u1\tinstalled\tok\n"

func TestWindowsPackageExport(t *testing.T) {
	export := fmt.Sprintf(`"package_export":{"format":"windows-dism","sha256":"%x"}`, sha256.Sum256([]byte(sampleDISM)))
	guest := strings.Replace(guestRecord, `"installed":[{"name":"KB1","version":"1"}]`, export, 1)
	doc := fmt.Sprintf(`{"schema":"krino.collection/v1","snapshot_sha256":"%x","items":[{"asset":"c","guest":%s}]}`, sha256.Sum256([]byte(baseInventory)), guest)
	base := strings.NewReader
	out, err := CollectWithPackages(base(baseInventory), base(doc), base(sampleDISM))
	if err != nil {
		t.Fatal(err)
	}
	p := readSample(t, out, "")
	if p.Totals.Gaps != 4 || p.Totals.Instances != 0 || bytes.Contains(out, []byte("KB000001")) || !bytes.Contains(out, []byte(`"noninstalled_records":1`)) {
		t.Fatal("coverage, privacy or supersedence")
	}
	if _, err := CollectEvidence(base(baseInventory), base(doc)); err == nil {
		t.Fatal("missing external data")
	}
	for _, bad := range []string{
		strings.Replace(doc, "windows-dism", "dpkg-query", 1),
		strings.Replace(doc, "windows", "linux", 1),
		strings.Replace(doc, export, `"installed":[],`+export, 1),
		strings.Replace(doc, `"vm":"vm-1"`, `"vm":"vm-2"`, 1),
		strings.Replace(doc, `"asset":"c"`, `"asset":"d"`, 1),
	} {
		if data, err := CollectWithPackages(base(baseInventory), base(bad), base(sampleDISM)); err == nil || data != nil {
			t.Fatal("ambiguous package mapping")
		}
	}
}

func TestPackageStateLimits(t *testing.T) {
	for _, tc := range []struct {
		format, os, raw string
		ok              bool
	}{
		{"dpkg-query", "linux", sampleDeb, true},
		{"dpkg-query", "linux", sampleDeb + "sample:arm64\t1\tinstalled\tok\n", true},
		{"dpkg-query", "linux", sampleDeb + sampleDeb, false},
		{"dpkg-query", "linux", strings.TrimSpace(sampleDeb), false},
		{"dpkg-query", "linux", strings.ReplaceAll(sampleDeb, "installed", "half-installed"), false},
		{"dpkg-query", "linux", strings.ReplaceAll(sampleDeb, "ok", "reinstreq"), false},
		{"dpkg-query", "linux", strings.Repeat(sampleDeb, 10001), false},
		{"windows-dism", "windows", sampleDISM, true},
		{"windows-dism", "windows", strings.ReplaceAll(sampleDISM, "Installed", "InstallPending"), false},
		{"windows-dism", "windows", strings.ReplaceAll(sampleDISM, "Installed", "Superseded"), false},
		{"windows-dism", "windows", strings.ReplaceAll(sampleDISM, "PackageState", "other"), false},
		{"windows-dism", "windows", strings.ReplaceAll(sampleDISM, `"PackageState":`, `"PackageState":"Installed","PackageState":`), false},
		{"windows-dism", "windows", strings.ReplaceAll(sampleDISM, "~amd64~~", "/"), false},
	} {
		g := guestExport{OS: tc.os, Export: &PackageExport{tc.format, fmt.Sprintf("%x", sha256.Sum256([]byte(tc.raw)))}}
		if g.readPackages(strings.NewReader(tc.raw)) != tc.ok {
			t.Errorf("unexpected %s result for %.90q", tc.format, tc.raw)
		}
	}
}
