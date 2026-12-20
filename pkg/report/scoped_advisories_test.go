package report

import (
	"bytes"
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"
	"time"
)

// These controlled records exercise authorization and identity, not a feed
// activation or an independent scanner observation.
const (
	testScopedID  = "CVE-2099-29383"
	testScopedGH  = `[{"ghsa_id":"GHSA-2222-3333-4444","cve_id":"CVE-2099-29383","type":"reviewed","updated_at":"2025-01-01T00:00:00Z","vulnerabilities":[{"package":{"name":"@acme/parser","ecosystem":"npm"},"vulnerable_version_range":"< 1.2.4","first_patched_version":"1.2.4"}]}]`
	testScopedOSV = `{"id":"GHSA-2222-3333-4444","aliases":["CVE-2099-29383"],"modified":"2025-01-01T00:00:00Z","published":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"@acme/parser","purl":"pkg:npm/%40acme/parser"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.4"}]}],"versions":["1.2.3"]}]}`
)

func signedScoped(t *testing.T, now time.Time, gh, osv string) (*Research, error) {
	t.Helper()
	const raw = `{"cveMetadata":{"cveId":"CVE-2099-29383","state":"PUBLISHED","datePublished":"2025-01-01T00:00:00Z","dateUpdated":"2025-01-01T00:00:00Z"},"containers":{"cna":{}}}`
	doc := fixtureBytes(t, map[string]any{
		"schema": "krino.research/v1", "retrieved": now, "expires": now.Add(time.Hour),
		"entries": []any{map[string]any{
			"source": "cveawg.mitre.org", "record": []byte(raw), "github": []byte(gh), "github_osv": [][]byte{[]byte(osv)},
		}},
	})
	k := newSignedFixture(t)
	return VerifyResearch(bytes.NewReader(doc), bytes.NewReader(ed25519.Sign(k.private, doc)), bytes.NewReader(k.public), contextHash(doc), now)
}

func TestScopedSignedResearch(t *testing.T) {
	now := time.Now().UTC()
	index, err := signedScoped(t, now, testScopedGH, testScopedOSV)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string][2]string{"@acme/parser": {"1.2.2", "1.2.3"}, "@other/parser": {"1.2.2", "1.2.3"}, "parser": {"1.2.2", "1.2.3"}}
	rows := index.ComparePins("npm", pins, now)
	if len(rows) != 3 || rows[0].Package != "@acme/parser" || !slices.Equal(rows[0].Conflicts, []string{testScopedID}) || len(rows[1].Conflicts)+len(rows[2].Conflicts) != 0 {
		t.Fatal(rows)
	}
	if index.ComparePins("npm", pins, index.Expires) != nil {
		t.Fatal("stale comparison")
	}
	rec := index.Records[testScopedID]
	f := Instance{Identity: Identity{Component: "npm:@acme/parser:1.2.3", Installed: "1.2.3"}}
	if m := rec.observedPackage(&f); m == nil || m.State != "listed affected" || m.Boundary != "1.2.4" || m.NoFixListed {
		t.Fatal(m)
	}
	f.Component = "npm:@other/parser:1.2.3"
	if rec.observedPackage(&f) != nil {
		t.Fatal("different scope")
	}
	const url = "pkg:npm/%40acme/parser@1.2.3"
	inventory := &FileInventory{Packages: []FilePackage{
		{PURL: url, Name: "parser", Version: "1.2.3", ID: "scoped"},
		{PURL: "pkg:npm/parser@1.2.3", Name: "parser", Version: "1.2.3", ID: "bare"},
		{PURL: "pkg:npm/%40other/parser@1.2.3", Name: "parser", Version: "1.2.3", ID: "other"},
	}}
	for _, pkg := range inventory.Packages {
		file := &FileInventory{Packages: []FilePackage{pkg}}
		if _, err := file.items(); err != nil {
			t.Fatal(err)
		}
		p := Portfolio{Software: &SoftwareProof{Expires: index.Expires}, Coverage: []RunCoverage{{Asset: "a"}}, Imports: []ImportedEvidence{{Manifest: "a", File: file}}}
		hits, err := index.InventoryMatches(&p, now)
		if err != nil || len(p.Findings) != 0 {
			t.Fatal(hits, err)
		}
		if pkg.ID == "scoped" {
			if len(hits) != 1 || hits[0].Component != "scoped" || hits[0].Assessment.Name != "@acme/parser" {
				t.Fatal(hits)
			}
		} else if len(hits) != 0 {
			t.Fatal("cross-scope match", pkg, hits)
		}
	}
	for _, bad := range []string{"%40other/parser", "@acme/parser", "%2540acme/parser", "%40acme%2Fparser", "parser", "%40acme/parser?arch=x86_64"} {
		if _, err := signedScoped(t, now, testScopedGH, strings.Replace(testScopedOSV, "%40acme/parser", bad, 1)); err == nil {
			t.Fatal("accepted substitution", bad)
		}
	}
}

func TestMissingFixIsNotAnUpgrade(t *testing.T) {
	now := time.Now().UTC()
	open := strings.Replace(testScopedOSV, `,{"fixed":"1.2.4"}`, "", 1)
	gh := strings.NewReplacer("< 1.2.4", ">= 0.0.0", `"first_patched_version":"1.2.4"`, `"first_patched_version":null`).Replace(testScopedGH)
	closed := strings.Replace(testScopedOSV, `"fixed":"1.2.4"`, `"last_affected":"1.2.3"`, 1)
	entry := strings.Split(strings.Split(testScopedGH, `"vulnerabilities":[`)[1], "]")[0]
	conflict := strings.Replace(testScopedGH, entry, entry+","+strings.Replace(entry, `:"1.2.4"`, `:"1.2.5"`, 1), 1)
	for _, tc := range []struct {
		bulletin, osv string
		corroborated  bool
	}{
		{gh, open, true},
		{strings.Replace(gh, ">= 0.0.0", "<= 1.2.3", 1), closed, true},
		{strings.Replace(gh, `,"first_patched_version":null`, "", 1), open, false},
		{strings.Replace(gh, `:null`, `:""`, 1), open, false},
		{testScopedGH, open, false},
		{conflict, testScopedOSV, false},
	} {
		idx, err := signedScoped(t, now, tc.bulletin, tc.osv)
		if err != nil {
			t.Fatal(err)
		}
		rec := idx.Records[testScopedID]
		f := Instance{Identity: Identity{Component: "npm:@acme/parser:1.2.3", Installed: "1.2.3"}}
		m := rec.observedPackage(&f)
		if m == nil || m.NoFixListed != tc.corroborated || m.Boundary != "" || (m.State == "listed affected") != tc.corroborated {
			t.Fatal(tc.bulletin, m)
		}
		pins := map[string][2]string{"@acme/parser": {"1.2.2", "1.2.3"}}
		r := idx.ComparePins("npm", pins, now)
		if len(r) != 1 || len(r[0].Affected) != 0 || !slices.Equal(r[0].Conflicts, []string{testScopedID}) {
			t.Fatal(r)
		}
	}
}

func TestScopePreservedInSBOM(t *testing.T) {
	hash := strings.Repeat("a", 64)
	const components = `[{"bom-ref":"one","group":"@acme","name":"parser","version":"1.2.3","purl":"pkg:npm/%40acme/parser@1.2.3"},{"bom-ref":"two","name":"@other/parser","version":"1.2.3","purl":"pkg:npm/%40other/parser@1.2.3"},{"bom-ref":"three","name":"parser","version":"1.2.3","purl":"pkg:npm/parser@1.2.3"}]`
	image := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","hashes":[{"alg":"SHA-256","content":"` + hash + `"}]}},"components":` + components + `}`
	file := `{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"component":{"type":"file","bom-ref":"root","name":"demo","version":"sha256:` + hash + `"},"tools":{"components":[{"name":"syft","version":"` + syftVersion + `"}]}},"components":` + components + `}`
	for _, raw := range []string{image, file} {
		read := func(data string) ([]component, error) {
			if raw == image {
				return readSBOM("cyclonedx", []byte(data), "sha256:"+hash)
			}
			inv, err := fileSBOM("cyclonedx", []byte(data), "sha256:"+hash)
			if err != nil {
				return nil, err
			}
			return inv.items()
		}
		items, err := read(raw)
		if err != nil || len(items) != 3 || items[0].Name != "@acme/parser" || items[1].Name != "@other/parser" || items[2].Name != "parser" {
			t.Fatal(items, err)
		}
		for _, bad := range []string{
			strings.Replace(raw, `"group":"@acme"`, `"group":"@other"`, 1),
			strings.Replace(raw, "%40acme", "%40other", 1),
			strings.Replace(raw, "%40other", "%40acme", 1),
			strings.Replace(raw, "@other/parser", "@acme/parser", 1),
			strings.Replace(raw, "%40other/parser", "%40other%2Fparser", 1),
			strings.Replace(raw, "%40other/parser@1.2.3", "%40other/parser@1.2.4", 1),
			strings.Replace(raw, "%40other/parser@1.2.3", "%40other/parser@1.2.3?repository_url=example", 1),
		} {
			if _, err := read(bad); err == nil {
				t.Fatal("ambiguous or substituted identity accepted", bad)
			}
		}
	}
}

func TestDebianSourceIntroduction(t *testing.T) {
	now := time.Now().UTC()
	const deb = `{"id":"DEBIAN-CVE-2099-29383","modified":"2025-01-01T00:00:00Z","published":"2025-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Debian:12","name":"parser","purl":"pkg:deb/debian/parser?arch=source&distro=bookworm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1:2.0-1+deb12u2"},{"fixed":"1:2.0-1+deb12u4"}]}]}]}`
	var rec Record
	if !rec.addPackages(testScopedID, []byte(deb), nil, nil, now) {
		t.Fatal("bounded source release rejected")
	}
	f := FindingReview{Package: PackageScope{Ecosystem: "deb", Distribution: "debian-12"}, Source: "parser", Installed: "1:2.0-1+deb12u3+b1"}
	for _, pair := range [][2]string{
		{"1:2.0-1+deb12u2~rc1", ""},
		{"1:2.0-1+deb12u2", "listed affected"},
		{"1:2.0-1+deb12u3", "listed affected"},
		{"1:2.0-1+deb12u4", "matches Debian fixed boundary"},
		{"1:2.0-1+deb12u5", "later build requires verification"},
	} {
		f.SourceVersion = pair[0]
		got := rec.assess(&f.Package, &f)
		if pair[1] == "" {
			if got != nil {
				t.Fatal("before introduction", got)
			}
		} else if got == nil || got.State != pair[1] || got.Introduced != "1:2.0-1+deb12u2" || got.Version != pair[0] {
			t.Fatal(pair, got)
		}
	}
}
