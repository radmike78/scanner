package report

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/match"
)

// Keep upstream data out of account-specific projections. Only structured
// identifiers and exact version assertions are usable. Never render prose.
type AdvisorySource struct {
	Revision  string    `json:"-"`
	ID        string    `json:"id"`
	Modified  time.Time `json:"modified"`
	Digest    string    `json:"sha256"`
	Supported int       `json:"supported_ranges"`
	Total     int       `json:"total_ranges"`
}
type PackageAssessment struct {
	Source      string `json:"source"`
	Name        string `json:"package"`
	Version     string `json:"version"`
	State       string `json:"state"`
	Introduced  string `json:"introduced_boundary,omitempty"`
	Boundary    string `json:"fixed_boundary,omitempty"`
	NoFixListed bool   `json:"no_fix_listed,omitempty"`
}
type vendorIndex struct {
	deb      map[[2]string]PackageAssessment
	upstream map[coordinate]PackageAssessment
}
type osvDocument struct {
	Upstream  []string  `json:"upstream"`
	ID        string    `json:"id"`
	Modified  time.Time `json:"modified"`
	Published time.Time `json:"published"`
	Withdrawn time.Time `json:"withdrawn"`
	Aliases   []string  `json:"aliases"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Versions []string `json:"versions"`
		Ranges   []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}
type githubBulletin struct {
	ID        string     `json:"ghsa_id"`
	CVE       string     `json:"cve_id"`
	Type      string     `json:"type"`
	Updated   time.Time  `json:"updated_at"`
	Withdrawn *time.Time `json:"withdrawn_at"`
	Entries   []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Range string    `json:"vulnerable_version_range"`
		Fixed githubFix `json:"first_patched_version"`
	} `json:"vulnerabilities"`
}

// A missing or empty property is not the same as an explicit JSON null.
type githubFix struct {
	explicit bool
	version  string
}

func (f *githubFix) UnmarshalJSON(raw []byte) error {
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	*f = githubFix{explicit: true}
	if value != nil {
		f.version = *value
		f.explicit = f.version != ""
	}
	return nil
}

var ghsaID = regexp.MustCompile(`^GHSA-([a-z0-9]{4}-){2}[a-z0-9]{4}$`)
var debSource = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,100}$`)
var debRelease = regexp.MustCompile(`^Debian:[1-9][0-9]?$`)
var sourceRelease = regexp.MustCompile(`^([0-9]{1,8}:)?[0-9][A-Za-z0-9.+~]*(-[A-Za-z0-9.+~]+)*$`)
var numericRelease = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,5}$`)
var stableRelease = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$`)
var nodePackage = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
var scopedNPM = regexp.MustCompile(`^@[a-z0-9][a-z0-9._~-]*/[a-z0-9][a-z0-9._~-]*$`)
var modulePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]+(\.[a-z]+)(/[A-Za-z0-9][A-Za-z0-9_.-]*)+$`)
var libraryName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+(:[a-zA-Z0-9_.-]+)?$`)

// Keep names exact for GitHub, OSV and package manager lookups. Only the
// leading scope delimiter changes in the canonical, versionless PURL. Never
// unescape untrusted paths or treat a bare package as another scope's alias.
func advisoryPURL(kind, name string) string {
	switch kind {
	case "maven":
		name = strings.Replace(name, ":", "/", 1)
	case "npm":
		if strings.HasPrefix(name, "@") {
			name = "%40" + name[1:]
		}
	}
	return "pkg:" + kind + "/" + name
}

// Match only the reviewed package and normalized range. A contradictory
// second assertion on that same branch invalidates the proposed boundary.
// Separate release branches can have different, legitimate fix versions.
func (g *githubBulletin) confirms(family, name, lo, fix, last string) bool {
	var expected string
	switch {
	case fix != "":
		expected = "< " + fix
	case last != "":
		expected = "<= " + last
	default:
		expected = ">= " + lo
	}
	if lo != "0" && (last != "" || fix != "") {
		expected = ">= " + lo + ", " + expected
	}
	found := false
	for _, v := range g.Entries {
		if v.Package.Name != name || v.Package.Ecosystem != family {
			continue
		}
		if v.Range != expected && !(lo == "0" && fix == "" && last == "" && v.Range == ">= 0.0.0") {
			continue
		}
		if !v.Fixed.explicit || v.Fixed.version != fix {
			return false
		}
		found = true
	}
	return found
}

func (r *Record) addPackages(id string, deb, github []byte, osv [][]byte, at time.Time) bool {
	if deb == nil && github == nil && osv == nil {
		return true
	}
	r.vendor = &vendorIndex{map[[2]string]PackageAssessment{}, map[coordinate]PackageAssessment{}}
	if deb != nil && !r.addOSV(deb, id, nil, at, false) {
		return false
	}
	if github == nil && osv == nil {
		return true
	}
	var entries []jsontext.Value
	if len(github) > 1<<20 || checkComplexity(github) != nil || json.Unmarshal(github, &entries) != nil || len(entries) == 0 || len(entries) > 8 || len(entries) != len(osv) {
		return false
	}
	seen := map[string]bool{}
	for i, data := range entries {
		var a githubBulletin
		if json.Unmarshal(data, &a) != nil {
			return false
		}
		if !ghsaID.MatchString(a.ID) || seen[a.ID] || a.CVE != id || a.Type != "reviewed" || a.Withdrawn != nil || a.Updated.IsZero() || a.Updated.After(at) || len(a.Entries) == 0 || len(a.Entries) > 128 {
			return false
		}
		seen[a.ID] = true
		if !r.addOSV(osv[i], id, &a, at, false) {
			return false
		}
		revision := publisherRevision(data)
		if revision == "" {
			return false
		}
		r.Sources = append(r.Sources, AdvisorySource{Revision: revision, ID: a.ID, Modified: a.Updated, Digest: contextHash(data)})
	}
	return true
}

func (r *Record) addOSV(raw []byte, id string, gh *githubBulletin, at time.Time, ubuntu bool) bool {
	var doc osvDocument
	if len(raw) > 1<<20 || checkComplexity(raw) != nil || json.Unmarshal(raw, &doc) != nil || !doc.Withdrawn.IsZero() || doc.Published.IsZero() || doc.Modified.Before(doc.Published) || doc.Modified.After(at) || len(doc.Affected) == 0 || len(doc.Affected) > 128 {
		return false
	}
	if ubuntu {
		if gh != nil || doc.ID != "UBUNTU-"+id || !slices.Equal(doc.Upstream, []string{id}) || len(doc.Aliases) > 0 {
			return false
		}
		if r.vendor == nil {
			r.vendor = &vendorIndex{map[[2]string]PackageAssessment{}, map[coordinate]PackageAssessment{}}
		}
	} else if gh == nil {
		if doc.ID != "DEBIAN-"+id {
			return false
		}
	} else if doc.ID != gh.ID || !slices.Contains(doc.Aliases, id) {
		return false
	}
	src := AdvisorySource{Revision: publisherRevision(raw), ID: "OSV/" + doc.ID, Modified: doc.Modified, Digest: contextHash(raw), Total: len(doc.Affected)}
	if src.Revision == "" {
		return false
	}
	for _, a := range doc.Affected {
		p := a.Package
		if len(p.Name) > 128 || len(a.Ranges) != 1 {
			continue
		}
		strict := gh != nil && (p.Ecosystem == "npm" || p.Ecosystem == "Go" || p.Ecosystem == "crates.io" || p.Ecosystem == "NuGet" || p.Ecosystem == "RubyGems")
		if kind := a.Ranges[0].Type; kind != "ECOSYSTEM" && !(strict && kind == "SEMVER") {
			continue
		}
		events := a.Ranges[0].Events
		if len(events) < 1 || len(events) > 2 || len(events[0]) != 1 {
			continue
		}
		lo := events[0]["introduced"]
		var fix, last string
		if len(events) == 2 {
			fix, last = events[1]["fixed"], events[1]["last_affected"]
			if len(events[1]) != 1 || fix == "" && last == "" {
				continue
			}
		}
		// An open range never authorizes extrapolation beyond the
		// explicit version list. Debian still requires a source boundary.
		if lo == "" || fix != "" && !vendorVersion.MatchString(fix) || gh == nil && fix == "" {
			continue
		}
		note := PackageAssessment{Source: src.ID, Name: p.Name, Boundary: fix, State: "listed affected"}
		if gh == nil {
			if !debSource.MatchString(p.Name) || !sourceRelease.MatchString(fix) || (!ubuntu && !debRelease.MatchString(p.Ecosystem)) {
				continue
			}
			if lo != "0" {
				if len(lo) > 128 || !sourceRelease.MatchString(lo) || match.Compare("deb", lo, fix) >= 0 {
					continue
				}
				note.Introduced = lo
			}
			distribution := "debian-" + strings.TrimPrefix(p.Ecosystem, "Debian:")
			if ubuntu {
				// Never transfer a boundary between source series or support channels.
				dist := map[string]string{"Ubuntu:22.04:LTS": "jammy", "Ubuntu:24.04:LTS": "noble"}[p.Ecosystem]
				if dist == "" {
					continue
				}
				if p.PURL != "pkg:deb/ubuntu/"+p.Name+"?arch=source&distro="+dist {
					return false
				}
				distribution = "ubuntu-" + strings.TrimSuffix(strings.TrimPrefix(p.Ecosystem, "Ubuntu:"), ":LTS")
			} else if p.PURL != "" {
				dist := map[string]string{"Debian:11": "bullseye", "Debian:12": "bookworm", "Debian:13": "trixie", "Debian:14": "forky"}[p.Ecosystem]
				if dist == "" || p.PURL != "pkg:deb/debian/"+p.Name+"?arch=source&distro="+dist {
					return false
				}
			}
			k := [2]string{distribution, p.Name}
			if _, ok := r.vendor.deb[k]; ok {
				return false
			}
			r.vendor.deb[k] = note
			src.Supported++
			continue
		}
		family := map[string]string{"PyPI": "pip", "Maven": "maven", "npm": "npm", "Go": "go", "crates.io": "rust", "NuGet": "nuget", "RubyGems": "rubygems"}[p.Ecosystem]
		kind := strings.ToLower(p.Ecosystem)
		validName := libraryName.MatchString(p.Name) && (family == "maven") == strings.Contains(p.Name, ":")
		if family == "go" {
			kind = "golang"
			validName = modulePath.MatchString(p.Name)
		}
		if family == "rust" {
			kind = "cargo"
		}
		if family == "rubygems" {
			kind = "gem"
		}
		if family == "npm" || family == "rust" || family == "rubygems" || family == "nuget" {
			validName = nodePackage.MatchString(p.Name)
		}
		if family == "npm" && scopedNPM.MatchString(p.Name) {
			validName = true
		}
		validVersion := numericRelease.MatchString
		if strict {
			validVersion = stableRelease.MatchString
		}
		if family == "" || !validName || len(a.Versions) == 0 || lo != "0" && !validVersion(lo) ||
			fix != "" && !validVersion(fix) || last != "" && !validVersion(last) {
			continue
		}
		if p.PURL != "" && p.PURL != advisoryPURL(kind, p.Name) {
			return false
		}
		agreed := gh.confirms(family, p.Name, lo, fix, last)
		if agreed {
			// Exact inventory hits still require the explicit version list.
			// Only corroborated, closed numeric intervals may veto a proposed edit.
			if stableRelease.MatchString(fix) && (lo == "0" || stableRelease.MatchString(lo)) &&
				match.Compare(family, lo, fix) < 0 {
				r.limits = append(r.limits, repairInterval{kind: kind, name: p.Name, family: family, lower: lo, fix: fix})
			}
			note.NoFixListed = fix == ""
			src.Supported++
		} else {
			note.State = "unconfirmed range"
			note.Boundary = ""
		}
		for _, version := range a.Versions {
			if !validVersion(version) {
				continue
			}
			if len(r.vendor.upstream) >= 4096 {
				return false
			}
			key := coordinate{kind, p.Name, version}
			n := note
			n.Version = version
			if prior, ok := r.vendor.upstream[key]; ok && prior != n || match.Compare(family, version, lo) < 0 ||
				fix != "" && match.Compare(family, version, fix) >= 0 ||
				last != "" && match.Compare(family, version, last) > 0 {
				n.NoFixListed = false
				n.State = "unconfirmed range"
				n.Boundary = ""
			}
			r.vendor.upstream[key] = n
		}
	}
	r.Sources = append(r.Sources, src)
	return true
}

// Debian and Ubuntu publish source-package boundaries. Never compare an upstream or
// binary version against one. A boundary match alone cannot close a finding.
func (r Record) assess(scope *PackageScope, review *FindingReview) *PackageAssessment {
	if r.vendor == nil || review == nil || scope == nil || *scope != review.Package || review.Source == "" {
		return nil
	}
	if scope.Ecosystem == "deb" {
		v, ok := r.vendor.deb[[2]string{scope.Distribution, review.Source}]
		if !ok || len(review.SourceVersion) > 128 || !sourceRelease.MatchString(review.SourceVersion) {
			return nil
		}
		v.Version = review.SourceVersion
		// A source below a branch's introduction does not establish a
		// negative verdict. It has no matching evidence on this branch.
		if v.Introduced != "" && match.Compare("deb", v.Version, v.Introduced) < 0 {
			return nil
		}
		switch match.Compare("deb", v.Version, v.Boundary) {
		case 0:
			v.State = "matches Debian fixed boundary"
			if strings.HasPrefix(scope.Distribution, "ubuntu-") {
				v.State = "matches Ubuntu fixed boundary"
			}
		case 1:
			v.State = "later build requires verification"
		}
		return &v
	}
	if review.Installed != review.SourceVersion {
		return nil
	}
	v, ok := r.vendor.upstream[coordinate{scope.Ecosystem, review.Source, review.SourceVersion}]
	if !ok {
		return nil
	}
	return &v
}

// InventoryMatch is an investigation lead on a saved file. It is never
// added to a scanner run, a coverage count or the signed reviewer input.
type InventoryMatch struct {
	Identity
	Priority   string
	Assessment PackageAssessment
}

type advisoryHit struct {
	id   string
	note PackageAssessment
}

func (r *Research) indexPackages(id string, rec Record) bool {
	if rec.vendor == nil {
		return true
	}
	if r.packages == nil {
		r.packages = map[string][]advisoryHit{}
	}
	for _, limit := range rec.limits {
		r.count++
		if r.count > 50000 {
			return false
		}
		if r.limits == nil {
			r.limits = map[coordinate][]repairInterval{}
		}
		limit.id = id
		key := replacementKey(coordinate{limit.kind, limit.name, ""})
		if len(r.limits[key]) >= 256 {
			return false
		}
		r.limits[key] = append(r.limits[key], limit)
	}
	for k, v := range rec.vendor.upstream {
		purl := advisoryPURL(k.kind, k.name) + "@" + k.version
		r.count++
		if r.count > 50000 {
			return false
		}
		r.indexReplacement(k, id)
		r.packages[purl] = append(r.packages[purl], advisoryHit{id, v})
	}
	return true
}

func (r *Research) InventoryMatches(p *Portfolio, now time.Time) ([]InventoryMatch, error) {
	if p.Software == nil || !now.Before(p.Software.Expires) || now.Before(r.Retrieved) || !now.Before(r.Expires) || len(p.Imports) != 1 || p.Imports[0].File == nil || len(p.Coverage) == 0 || p.Coverage[0].Asset != p.Imports[0].Manifest {
		return nil, errResearch
	}
	a := p.Coverage[0]
	var out []InventoryMatch
	for _, pkg := range p.Imports[0].File.Packages {
		for _, hit := range r.packages[pkg.PURL] {
			// Some SBOM producers store the scope separately. A leaf
			// can only match after the complete canonical PURL lookup.
			name := hit.note.Name
			if scopedNPM.MatchString(name) && pkg.Name != name {
				_, name, _ = strings.Cut(name, "/")
			}
			if pkg.Version != hit.note.Version || pkg.Name != name && !strings.HasSuffix(name, ":"+pkg.Name) {
				continue
			}
			if len(out) >= 4096 {
				return nil, errResearch
			}
			f := Instance{Identity: Identity{App: a.App, Asset: a.Asset, Kind: a.Kind, Advisory: hit.id, Component: pkg.ID, Installed: pkg.Version}, Risk: Priority{Level: "Review"}}
			tmp := Portfolio{Research: r}
			tmp.researchFor(&f, now)
			out = append(out, InventoryMatch{f.Identity, f.Risk.Level, hit.note})
		}
	}
	return out, nil
}

// UseOfflineCoverage is for a replay whose stored processor revision identifies
// the offline worker. Browser imports cannot opt in through their lineage.
func (p *Portfolio) UseOfflineCoverage() {
	until := time.Time{}
	for i, c := range p.Coverage {
		_, v, _ := strings.Cut(c.Lineage, " expires=")
		expiry, err := time.Parse(time.RFC3339, v)
		if err != nil || i > 0 && !expiry.Equal(until) {
			until = time.Time{}
			break
		}
		until = expiry
	}
	p.workerUntil = &until
}

// Exact structured upstream evidence only. A match aids planning and cannot
// establish vendor support for an OS build, reachability or remediation.
func (r Record) observedPackage(f *Instance) *PackageAssessment {
	if r.vendor == nil || f.Package != nil {
		return nil
	}
	typ, rest, ok := strings.Cut(f.Component, ":")
	if !ok || f.Installed == "" || !strings.HasSuffix(rest, ":"+f.Installed) {
		return nil
	}
	name := strings.TrimSuffix(rest, ":"+f.Installed)
	kind := map[string]string{"python": "pypi", "java": "maven", "npm": "npm", "golang": "golang", "cargo": "cargo", "gem": "gem", "nuget": "nuget"}[typ]
	if kind == "" {
		return nil
	}
	v := f.Installed
	if kind == "golang" {
		v = strings.TrimPrefix(v, "v")
	}
	note, ok := r.vendor.upstream[coordinate{kind, name, v}]
	if !ok {
		return nil
	}
	return &note
}
