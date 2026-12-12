// Package ingest reads other scanners' reports so Krino can reconcile them.
//
// Studies of container scanners find that they agree far less than people
// assume: in one, only 3.4% of findings were reported by all five tools; in
// another, two popular scanners reported the same number of vulnerabilities
// for only 15% of images. Most of the disagreement has known causes —
// distro backports, NVD product-name matching, feed timing, packages one
// tool inventories and another does not — and the useful output is not the
// union of everyone's list but an explanation of each difference and one
// answer about what to do.
//
// This package turns Trivy JSON, Grype JSON and SARIF reports into findings
// on the asset Krino scanned, keyed the way Krino keys its own, so the
// consensus package can compare like with like.
package ingest

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
)

// Report is one tool's findings, mapped onto Krino's asset.
type Report struct {
	Engine   string
	Version  string
	Format   string
	Findings []finding.Finding
	// Unmapped counts results that could not be tied to a package.
	Unmapped int
	// Digest is the image digest the report says it scanned, if it says.
	Digest string
	// Warnings are things the reader noticed but could not settle.
	Warnings []string
}

const maxReportBytes = 16 << 20

// Load reads a report file and maps it onto the asset.
func Load(path string, a *asset.Asset) (*Report, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxReportBytes {
		return nil, fmt.Errorf("report must be a regular file up to 16 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(raw, a)
}

// Parse detects the format and reads it.
func Parse(raw []byte, a *asset.Asset) (*Report, error) {
	if a == nil || len(raw) > maxReportBytes {
		return nil, fmt.Errorf("report requires an asset and at most 16 MiB")
	}
	// Check structural limits before allocating nested result slices. Reject
	// duplicate fields, invalid UTF-8 and ambiguous format markers.
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	objects := 0
	for n := 0; ; n++ {
		tok, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if tok.Kind() == '{' {
			objects++
		}
		if err != nil || dec.StackDepth() > 64 || n >= 1000000 || objects > 100000 {
			return nil, fmt.Errorf("invalid JSON or report complexity limit exceeded")
		}
	}
	var probe struct {
		Schema  jsontext.Value `json:"SchemaVersion"`
		Results jsontext.Value `json:"Results"`
		Matches jsontext.Value `json:"matches"`
		Runs    jsontext.Value `json:"runs"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return nil, fmt.Errorf("expected one JSON report")
	}
	var r *Report
	var err error
	switch {
	case string(probe.Schema) == "2" && probe.Results.Kind() == '[' && probe.Matches == nil && probe.Runs == nil:
		r, err = trivy(raw, a)
	case probe.Matches.Kind() == '[' && probe.Runs == nil && probe.Results == nil && probe.Schema == nil:
		r, err = grype(raw, a)
	case probe.Runs.Kind() == '[' && probe.Matches == nil && probe.Results == nil && probe.Schema == nil:
		r, err = sarif(raw, a)
	default:
		return nil, fmt.Errorf("expected one Trivy v2, Grype or SARIF report with an explicit result array")
	}
	if err != nil {
		return nil, fmt.Errorf("invalid saved report contents")
	}
	if r.Digest != "" && a.Source.Digest != "" && r.Digest != a.Source.Digest && r.Digest != a.Source.IndexDigest {
		// Not fatal: a report often records the multi-architecture index
		// digest where Krino records the platform image's. But it is said,
		// because comparing two different images would invent disagreements.
		r.Warnings = append(r.Warnings, fmt.Sprintf("%s recorded digest %s; Krino scanned %s. If these are not the index and platform digests of the same tag, the comparison is not meaningful",
			r.Engine, r.Digest, a.Source.Digest))
	}
	return r, nil
}

// pkgType maps the many names tools use onto Krino's package types.
func pkgType(t string) string {
	switch strings.ToLower(t) {
	case "deb", "debian", "ubuntu":
		return "deb"
	case "apk", "alpine", "wolfi", "chainguard":
		return "apk"
	case "rpm", "redhat", "centos", "rocky", "alma", "almalinux", "amazon", "oracle", "suse", "opensuse", "photon", "fedora", "azurelinux", "cbl-mariner":
		return "rpm"
	case "go-module", "gobinary", "gomod", "golang", "go":
		return "golang"
	case "npm", "node-pkg", "yarn", "pnpm", "javascript":
		return "npm"
	case "python", "python-pkg", "pip", "pipenv", "poetry", "pypi", "uv":
		return "python"
	case "java-archive", "jar", "pom", "gradle", "maven", "java", "jenkins-plugin":
		return "java"
	case "gem", "gemspec", "bundler", "ruby":
		return "gem"
	case "dotnet", "nuget", "dotnet-core", "dotnet-deps":
		return "nuget"
	case "rust-crate", "cargo", "rust-binary", "rust":
		return "cargo"
	}
	return strings.ToLower(t)
}

func normName(typ, name string) string {
	n := strings.ToLower(name)
	if typ == "python" {
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
	}
	return n
}

func normVersion(typ, v string) string {
	if typ == "golang" {
		return strings.TrimPrefix(v, "v")
	}
	return v
}

// index finds Krino's own package for a (type, name, version), so an imported
// finding lands on the same key Krino's finding has.
type index map[string]asset.Package

func newIndex(a *asset.Asset) index {
	idx := index{}
	for _, p := range a.Packages {
		idx[p.Type+"|"+normName(p.Type, p.Name)+"|"+normVersion(p.Type, p.Version)] = p
	}
	return idx
}

// ref returns the package reference for an imported result, and whether
// Krino's own inventory has the package.
func (idx index) ref(a *asset.Asset, typ, name, version, purl string) (*finding.PackageRef, bool) {
	typ = pkgType(typ)
	version = normVersion(typ, version)
	if p, ok := idx[typ+"|"+normName(typ, name)+"|"+version]; ok {
		return &finding.PackageRef{AssetID: a.ID, PackageID: p.ID, Name: p.Name, Version: p.Version, Type: p.Type, PURL: p.PURL}, true
	}
	return &finding.PackageRef{AssetID: a.ID, PackageID: typ + ":" + name + ":" + version, Name: name, Version: version, Type: typ, PURL: purl}, false
}

var cveRE = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// preferCVE returns the CVE among an id and its aliases, matching how Krino
// names findings, so a GHSA from one tool meets the CVE from another.
func preferCVE(id string, aliases ...string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	if m := cveRE.FindString(id); m != "" && !strings.HasPrefix(id, "GHSA-") {
		return m
	}
	return id
}

func severity(s string) finding.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return finding.SeverityCritical
	case "high":
		return finding.SeverityHigh
	case "medium", "moderate":
		return finding.SeverityMedium
	case "low", "negligible":
		return finding.SeverityLow
	}
	return finding.SeverityUnknown
}

// feedFor names the advisory source the way the consensus ranking expects.
func feedFor(src string) string {
	s := strings.ToLower(src)
	switch {
	case strings.HasPrefix(s, "nvd"):
		return "nvd"
	case strings.Contains(s, "redhat"), strings.Contains(s, "rhel"):
		return "redhat-csaf"
	case strings.Contains(s, "debian"):
		return "debian-oval"
	case strings.Contains(s, "ubuntu"):
		return "ubuntu-oval"
	case strings.Contains(s, "alpine"):
		return "alpine-secdb"
	case strings.Contains(s, "wolfi"), strings.Contains(s, "chainguard"):
		return "wolfi"
	case strings.Contains(s, "amazon"):
		return "amazon-alas"
	case strings.Contains(s, "suse"):
		return "suse"
	case strings.Contains(s, "ghsa"), strings.Contains(s, "github"):
		return "ghsa"
	case strings.Contains(s, "go-vulndb"), strings.Contains(s, "govulndb"), strings.Contains(s, "golang"):
		return "go-vulndb"
	case strings.Contains(s, "osv"):
		return "osv"
	}
	return s
}

func vectorScore(v string) float64 {
	if s, ok := match.CVSS31BaseScore(v); ok {
		return s
	}
	return 0
}
