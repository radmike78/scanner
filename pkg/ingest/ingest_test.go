package ingest

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// The fixtures follow each tool's documented output format, trimmed to the
// fields this package reads.

func image() *asset.Asset {
	return &asset.Asset{ID: "img", Source: asset.Source{Digest: "sha256:aaa"},
		Platform: asset.Platform{OS: "linux", Distro: "debian", DistroVersion: "12"},
		Packages: []asset.Package{
			{ID: "deb:libssl3:3.0.11-1~deb12u2", Name: "libssl3", Version: "3.0.11-1~deb12u2", Type: "deb", SourceName: "openssl"},
			{ID: "deb:bash:5.2.15-2+b2", Name: "bash", Version: "5.2.15-2+b2", Type: "deb"},
			{ID: "golang:golang.org/x/net:0.10.0", Name: "golang.org/x/net", Version: "0.10.0", Type: "golang"},
		}}
}

const trivyReport = `{"SchemaVersion":2,"ArtifactName":"example:1","Metadata":{"RepoDigests":["example@sha256:aaa"]},
"Results":[
 {"Target":"example:1 (debian 12.2)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2024-0001","PkgName":"libssl3","InstalledVersion":"3.0.11-1~deb12u2","FixedVersion":"3.0.13-1~deb12u1","Status":"fixed","Severity":"HIGH","CweIDs":["CWE-787"],"DataSource":{"ID":"debian"},"CVSS":{"nvd":{"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","V3Score":9.8}}},
  {"VulnerabilityID":"CVE-2024-0002","PkgName":"bash","InstalledVersion":"5.2.15-2+b2","Status":"affected","Severity":"MEDIUM","DataSource":{"ID":"nvd"}}]},
 {"Target":"app/lib/log4j-core-2.14.1.jar","Class":"lang-pkgs","Type":"jar","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2021-44228","PkgName":"org.apache.logging.log4j:log4j-core","InstalledVersion":"2.14.1","FixedVersion":"2.15.0","Status":"fixed","Severity":"CRITICAL","DataSource":{"ID":"ghsa"}}]}]}`

const grypeReport = `{"descriptor":{"name":"grype","version":"0.86.1"},"source":{"target":{"repoDigests":["example@sha256:aaa"]}},
"matches":[
 {"vulnerability":{"id":"GHSA-qppj-fm5r-hxr3","namespace":"github:language:go","severity":"High","fix":{"versions":["0.17.0"],"state":"fixed"}},
  "relatedVulnerabilities":[{"id":"CVE-2023-44487","cvss":[{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}],
  "matchDetails":[{"type":"exact-direct-match","matcher":"go-module-matcher"}],
  "artifact":{"name":"golang.org/x/net","version":"v0.10.0","type":"go-module","purl":"pkg:golang/golang.org/x/net@v0.10.0"}},
 {"vulnerability":{"id":"CVE-2024-0001","namespace":"debian:distro:debian:12","severity":"High","fix":{"versions":["3.0.15-1~deb12u1"],"state":"fixed"}},
  "artifact":{"name":"libssl3","version":"3.0.11-1~deb12u2","type":"deb"}}]}`

const sarifReport = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","version":"0.58.1"}},"results":[
 {"ruleId":"CVE-2024-0001","level":"error","message":{"text":"Package: libssl3\nInstalled Version: 3.0.11-1~deb12u2\nVulnerability CVE-2024-0001\nSeverity: HIGH\nFixed Version: 3.0.13-1~deb12u1\nLink: [CVE-2024-0001](https://avd.aquasec.com/nvd/cve-2024-0001)"}},
 {"ruleId":"CVE-2024-9999","level":"warning","message":{"text":"a result with no package"}}]}]}`

func krinoFindings() []finding.Finding {
	return []finding.Finding{
		{RuleID: "CVE-2024-0001", Asset: "img", Feed: "osv", FixedVersion: "3.0.15-1~deb12u1", FixState: finding.FixStateFixed,
			Weaknesses: []string{"CWE-787"}, Threat: finding.Threat{CISA: &finding.SSVCAssessment{Exploitation: "poc"}},
			Package: &finding.PackageRef{PackageID: "deb:libssl3:3.0.11-1~deb12u2", Name: "libssl3", Version: "3.0.11-1~deb12u2", Type: "deb"}},
	}
}

func TestTrivyFindingsLandOnKrinosKeys(t *testing.T) {
	r, err := Parse([]byte(trivyReport), image())
	if err != nil {
		t.Fatal(err)
	}
	if r.Engine != "trivy" || len(r.Findings) != 3 || len(r.Warnings) != 0 {
		t.Fatalf("report = %+v", r)
	}
	if r.Findings[0].Key() != "img|CVE-2024-0001|deb:libssl3:3.0.11-1~deb12u2" {
		t.Errorf("key = %s: an imported finding must meet Krino's finding on the same key", r.Findings[0].Key())
	}
	if r.Findings[1].Feed != "nvd" || r.Findings[0].Feed != "debian-oval" {
		t.Errorf("feeds = %s, %s", r.Findings[0].Feed, r.Findings[1].Feed)
	}
}

func TestGrypePrefersTheCVEAndStripsGoVersionPrefixes(t *testing.T) {
	r, err := Parse([]byte(grypeReport), image())
	if err != nil {
		t.Fatal(err)
	}
	f := r.Findings[0]
	if f.RuleID != "CVE-2023-44487" || f.Package.PackageID != "golang:golang.org/x/net:0.10.0" {
		t.Errorf("rule %s package %s", f.RuleID, f.Package.PackageID)
	}
	if f.Threat.CVSSBase != 7.5 {
		t.Errorf("cvss = %v", f.Threat.CVSSBase)
	}
}

func TestSARIFIsReadFromTheMessageAndUnmappedResultsAreCounted(t *testing.T) {
	r, err := Parse([]byte(sarifReport), image())
	if err != nil {
		t.Fatal(err)
	}
	if r.Engine != "trivy" || len(r.Findings) != 1 || r.Unmapped != 1 {
		t.Fatalf("report = %+v", r)
	}
	if r.Findings[0].Key() != "img|CVE-2024-0001|deb:libssl3:3.0.11-1~deb12u2" || r.Findings[0].FixedVersion != "3.0.13-1~deb12u1" {
		t.Errorf("finding = %+v", r.Findings[0])
	}
}

func TestReconcileExplainsEachDifference(t *testing.T) {
	a := image()
	tr, _ := Parse([]byte(trivyReport), a)
	gr, _ := Parse([]byte(grypeReport), a)
	merged, sum := Reconcile(krinoFindings(), []*Report{tr, gr}, a)

	by := map[string]finding.Finding{}
	for _, f := range merged {
		by[f.RuleID] = f
	}
	ssl := by["CVE-2024-0001"]
	if ssl.Consensus.Tier != "confirmed" {
		t.Errorf("libssl3 tier = %s", ssl.Consensus.Tier)
	}
	if len(ssl.Weaknesses) == 0 || ssl.Threat.CISA == nil {
		t.Errorf("Krino's enrichment was lost in the merge: %+v", ssl)
	}
	adj := strings.Join(ssl.Consensus.Adjudication, " | ")
	if !strings.Contains(adj, "engines disagree on the fix") || !strings.Contains(adj, "trivy: 3.0.13-1~deb12u1") {
		t.Errorf("fix disagreement not explained: %s", adj)
	}

	bash := by["CVE-2024-0002"]
	if bash.Consensus.Tier != "resolved" || !strings.Contains(strings.Join(bash.Consensus.Adjudication, " "), "NVD CPE data only") {
		t.Errorf("NVD-only distro match: %+v", bash.Consensus)
	}

	log4j := by["CVE-2021-44228"]
	if log4j.Consensus.Tier != "resolved" || !strings.Contains(strings.Join(log4j.Consensus.Adjudication, " "), "Krino's inventory has no") {
		t.Errorf("a package Krino did not inventory must say so: %+v", log4j.Consensus)
	}

	if sum.OnlyOthers != 3 || sum.NotInventoried != 1 || sum.FixDisagreements != 1 {
		t.Errorf("summary = %+v", sum)
	}
	if sum.Reported["trivy"] != 3 || sum.Reported["grype"] != 2 || sum.Reported["krino"] != 1 {
		t.Errorf("reported = %v", sum.Reported)
	}
}

func TestADifferentDigestIsAWarningNotAComparison(t *testing.T) {
	a := image()
	a.Source.Digest = "sha256:bbb"
	r, err := Parse([]byte(trivyReport), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) != 1 {
		t.Errorf("warnings = %v", r.Warnings)
	}
}

func TestTheIndexDigestIsTheSameImage(t *testing.T) {
	a := image()
	a.Source.Digest, a.Source.IndexDigest = "sha256:platform", "sha256:aaa"
	r, err := Parse([]byte(trivyReport), a)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) != 0 {
		t.Errorf("warnings = %v: the report named the index of the image Krino scanned", r.Warnings)
	}
}

func TestMetadataReportFormats(t *testing.T) {
	raw := `{"source":{"type":"sbom-file","target":"/metadata.json"},"descriptor":{"name":"grype","version":"0.122.1"},"matches":[]}`
	r, err := Parse([]byte(raw), image())
	if err != nil || r.Digest != "" || r.Version != "0.122.1" {
		t.Fatalf("file target: %+v %v", r, err)
	}
	for _, bad := range []string{strings.Replace(raw, "sbom-file", "image", 1), strings.Replace(raw, `"/metadata.json"`, `{}`, 1), strings.Replace(raw, `"/metadata.json"`, `null`, 1), strings.Replace(raw, "/metadata.json", "", 1)} {
		if _, err := Parse([]byte(bad), image()); err == nil {
			t.Fatal("unexpected target accepted")
		}
	}
	r, err = Parse([]byte(`{"SchemaVersion":2,"Trivy":{"Version":"0.77.0"},"Results":[]}`), image())
	if err != nil || r.Version != "0.77.0" {
		t.Fatal("lost Trivy version")
	}
}
