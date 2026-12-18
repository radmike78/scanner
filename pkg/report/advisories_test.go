package report

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPackageResearchScope(t *testing.T) {
	now := time.Now().UTC()
	const id = "CVE-2024-6387"
	const deb = `{"id":"DEBIAN-CVE-2024-6387","modified":"2025-01-01T00:00:00Z","published":"2024-07-01T00:00:00Z","affected":[{"package":{"name":"openssh","ecosystem":"Debian:12","purl":"pkg:deb/debian/openssh?arch=source&distro=bookworm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u3"}]}]}]}`
	var r Record
	if !r.addPackages(id, []byte(deb), nil, nil, now) {
		t.Fatal("valid release")
	}
	scope := PackageScope{Ecosystem: "deb", Distribution: "debian-12", Stream: "stable", Platform: "linux/amd64"}
	f := FindingReview{Package: scope, Source: "openssh", Installed: "9.2p1"}
	for suffix, state := range map[string]string{"2": "listed affected", "3": "matches Debian fixed boundary", "4": "later build requires verification", "3~test": "listed affected"} {
		f.SourceVersion = "1:9.2p1-2+deb12u" + suffix
		got := r.assess(&scope, &f)
		if got == nil || got.State != state {
			t.Fatalf("%v: %v", suffix, got)
		}
	}
	for _, s := range []string{"openssh-server", "", "OpenSSH"} {
		f.Source = s
		if r.assess(&scope, &f) != nil {
			t.Fatal("binary substitution")
		}
	}
	f.Source = "openssh"
	f.Package.Distribution = "debian-13"
	if r.assess(&scope, &f) != nil || r.assess(&f.Package, &f) != nil || r.assess(&scope, nil) != nil {
		t.Fatal("wrong scope")
	}
	for _, bad := range []string{strings.Replace(deb, "bookworm", "trixie", 1), strings.Replace(deb, "6387", "6388", 1), strings.Replace(deb, `"modified"`, `"withdrawn":"2025-01-02T00:00:00Z","modified"`, 1)} {
		if new(Record).addPackages(id, []byte(bad), nil, nil, now) {
			t.Fatal("bad origin")
		}
	}
}

func TestPackageResearchDisagreement(t *testing.T) {
	const gh = `[{"ghsa_id":"GHSA-2222-3333-4444","cve_id":"CVE-2099-90001","type":"reviewed","updated_at":"2025-01-01T00:00:00Z","vulnerabilities":[{"package":{"name":"demo","ecosystem":"pip"},"vulnerable_version_range":"< 3","first_patched_version":"3"}]}]`
	const osv = `{"id":"GHSA-2222-3333-4444","modified":"2025-01-01T00:00:00Z","published":"2025-01-01T00:00:00Z","aliases":["CVE-2099-90001"],"affected":[{"package":{"ecosystem":"PyPI","name":"demo","purl":"pkg:pypi/demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4"}]}],"versions":["2"]}]}`
	var r Record
	add := func(a, b string) bool {
		return r.addPackages("CVE-2099-90001", nil, []byte(a), [][]byte{[]byte(b)}, time.Now())
	}
	for _, bad := range []string{strings.Replace(osv, "90001", "90002", 1), strings.Replace(osv, "pypi/demo", "pypi/other", 1)} {
		if add(gh, bad) {
			t.Fatal("substitution")
		}
	}
	if add(strings.Replace(gh, "reviewed", "unreviewed", 1), osv) || !add(gh, osv) {
		t.Fatal("unexpected authority")
	}
	f := FindingReview{Package: PackageScope{Ecosystem: "pypi"}, Source: "demo", Installed: "2", SourceVersion: "2"}
	if m := r.assess(&f.Package, &f); m == nil || m.State != "unconfirmed range" || m.Boundary != "" {
		t.Fatal(m)
	}
	f.Installed = "1"
	if r.assess(&f.Package, &f) != nil {
		t.Fatal("version mismatch")
	}
}

// Opt-in interoperability check on fresh public records. Ephemeral keys
// exercise the importer only and do not establish publisher authorization.
func TestPublicPackageResearch(t *testing.T) {
	path := os.Getenv("KRINO_PACKAGE_RESEARCH_TEST")
	if path == "" {
		t.Skip("no freshly staged public sample")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k := newSignedFixture(t)
	index, err := VerifyResearch(bytes.NewReader(raw), bytes.NewReader(ed25519.Sign(k.private, raw)), bytes.NewReader(k.public), contextHash(raw), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, eco, dist, name, version, fix string }{
		{"CVE-2024-6387", "deb", "debian-12", "openssh", "1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3"},
		{"CVE-2024-6387", "deb", "debian-13", "openssh", "1:9.7p1-6", "1:9.7p1-7"},
		{researchCase, "maven", "apache", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.15.0"},
		{researchCase, "maven", "apache", "org.apache.logging.log4j:log4j-core", "2.12.1", "2.12.2"},
		{"CVE-2024-39689", "pypi", "python", "certifi", "2024.6.2", "2024.7.4"},
	} {
		f := FindingReview{Package: PackageScope{Ecosystem: tc.eco, Distribution: tc.dist}, Source: tc.name, SourceVersion: tc.version, Installed: tc.version}
		m := index.Records[tc.id].assess(&f.Package, &f)
		if m == nil || m.Boundary != tc.fix || m.State != "listed affected" {
			t.Errorf("%v got %v", tc, m)
			continue
		}
		t.Log(tc.id, tc.dist, *m)
	}
}

func TestNVDRevisionIgnoresEnvelopeTime(t *testing.T) {
	var a, b Record
	raw := `{"timestamp":"2026-01-01","vulnerabilities":[{"cve":{"id":"CVE-2021-44228","vulnStatus":"Analyzed","lastModified":"2025-10-21T23:25:23.000"}}]}`
	if !a.addNVD([]byte(raw), researchCase, time.Now()) || !b.addNVD([]byte(strings.Replace(raw, "01-01", "01-02", 1)), researchCase, time.Now()) || a.NVD == b.NVD || a.NVDRevision != b.NVDRevision {
		t.Fatal("unstable publisher identity")
	}
}

func TestPublisherRevision(t *testing.T) {
	a := []byte(`{"a":9007199254740992,"b":[1,2]}`)
	b := []byte(`{ "b": [1,2], "a":9007199254740992 }`)
	if publisherRevision(a) == "" || publisherRevision(a) != publisherRevision(b) || contextHash(a) == contextHash(b) {
		t.Fatal("object order changed revision")
	}
	for _, v := range []string{`{"a":9007199254740993,"b":[1,2]}`, `{"a":9007199254740992,"b":[2,1]}`, `{"a":1,"a":2}`} {
		if publisherRevision(a) == publisherRevision([]byte(v)) {
			t.Fatal("revision collision")
		}
	}
}
