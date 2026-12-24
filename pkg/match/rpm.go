package match

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// rpm distributions publish advisories per product, not per package
// release: one Red Hat advisory fixes openssl in RHEL 9 BaseOS, another in
// RHEL 9.2 EUS, another in OpenShift 4.16 for RHEL 9, each with its own
// fixed build. Matching an installed rpm against the wrong product's fix is
// either a false alarm or a missed flaw, so every rpm match is scoped to the
// products the package can actually have come from.

// Supported rpm distributions and their advisory archives.
const (
	EcoSUSE     Ecosystem = "SUSE"
	EcoOpenSUSE Ecosystem = "openSUSE"
)

// RedHatRepoCPEURL maps Red Hat repositories (content sets) to the product
// CPEs Red Hat's advisories are written against.
const RedHatRepoCPEURL = "https://security.access.redhat.com/data/metrics/repository-to-cpe.json"

// redHatRepoCPEFile is its name in the advisory directory.
const redHatRepoCPEFile = "redhat-repository-to-cpe.json"

// rpmEcosystems returns the archives that cover an rpm distribution, by its
// os-release ID.
func rpmEcosystems(distro string) []Ecosystem {
	switch distro {
	case "rhel", "centos":
		return []Ecosystem{EcoRedHat}
	case "rocky":
		return []Ecosystem{EcoRocky, EcoRedHat}
	case "almalinux":
		return []Ecosystem{EcoAlma, EcoRedHat}
	case "sles", "sled", "sle-micro", "sle_hpc", "suse":
		return []Ecosystem{EcoSUSE}
	case "opensuse-leap", "opensuse":
		// Leap 15.3+ is built from SLE packages; SUSE files its fixes for
		// Leap in both archives.
		return []Ecosystem{EcoSUSE, EcoOpenSUSE}
	case "opensuse-tumbleweed":
		return []Ecosystem{EcoOpenSUSE}
	}
	return nil
}

// rpmScope decides which advisory ecosystems ("Red Hat:enterprise_linux:9::
// baseos", "AlmaLinux:9", "SUSE:Linux Enterprise Server 15 SP6") apply to an
// image's rpms. base is the part before the first colon, which is how the
// index is keyed; accept reports whether the qualifier after it applies.
type rpmScope struct {
	base   string
	accept func(qualifier string) bool
}

// rpmScopesFor returns the advisory scopes for an image's rpms, in order
// of authority. Rocky Linux and AlmaLinux rebuild RHEL, and their own
// feeds miss some errata (Rocky's lacks part of the RHEL 9.4 cycle), so
// Red Hat's core RHEL advisories for the same release follow their own: a
// CVE the distribution has its own advisory for is judged by that one, and
// Red Hat's fills only what the distribution's feed does not mention.
func (db *DB) rpmScopesFor(a *asset.Asset) []rpmScope {
	d, ver := a.Platform.Distro, a.Platform.DistroVersion
	major, _, _ := strings.Cut(ver, ".")
	switch d {
	case "rhel", "centos":
		set := db.redHatProducts(a)
		if len(set) == 0 {
			return nil
		}
		return []rpmScope{{base: "red hat", accept: func(q string) bool { return set[strings.ToLower(q)] }}}
	case "rocky", "almalinux":
		if major == "" {
			return nil
		}
		base := map[string]string{"rocky": "rocky linux", "almalinux": "almalinux"}[d]
		core := coreRHEL(major)
		return []rpmScope{
			{base: base, accept: func(q string) bool { return q == major }},
			{base: "red hat", accept: func(q string) bool { return core[strings.ToLower(q)] }},
		}
	case "sles", "sled", "sle-micro", "sle_hpc", "suse":
		want := sleRelease(ver)
		if want == "" {
			return nil
		}
		return []rpmScope{{base: "suse", accept: func(q string) bool { return sleProductMatches(q, want) }}}
	case "opensuse-leap", "opensuse":
		if ver == "" {
			return nil
		}
		return []rpmScope{{base: "opensuse", accept: func(q string) bool { return strings.EqualFold(q, "Leap "+ver) }}}
	case "opensuse-tumbleweed":
		return []rpmScope{{base: "opensuse", accept: func(q string) bool { return strings.EqualFold(q, "Tumbleweed") }}}
	case "amzn", "ol", "fedora":
		eco := repoEcosystem(d, ver)
		if eco == "" {
			return nil
		}
		base, rel, _ := strings.Cut(string(eco), ":")
		return []rpmScope{{base: strings.ToLower(base), accept: func(q string) bool { return q == rel }}}
	}
	return nil
}

// sleRelease turns an os-release VERSION_ID (15.6, 15, 12.5) into the form
// SUSE product names use (15 SP6, 15, 12 SP5).
func sleRelease(v string) string {
	maj, minor, ok := strings.Cut(v, ".")
	if maj == "" {
		return ""
	}
	if !ok || minor == "0" {
		return maj
	}
	return maj + " SP" + minor
}

// sleProductMatches accepts the SUSE Linux Enterprise products of one
// service pack: Server, Desktop, the Modules (Basesystem, Server
// Applications, ...), High Performance Computing, Server for SAP, and the
// extended-support streams (LTSS, ESPOS). All carry the same package
// lineage within a service pack, and once a service pack leaves general
// support its fixes are published only for the extended streams: leaving
// those out would drop real flaws from the report instead of reporting
// them as fixed under extended support.
func sleProductMatches(product, release string) bool {
	if !strings.HasPrefix(product, "Linux Enterprise ") || strings.Contains(product, "Live Patching") {
		return false
	}
	for _, suffix := range []string{"", "-LTSS", "-ESPOS"} {
		if strings.HasSuffix(product, " "+release+suffix) {
			return true
		}
	}
	return false
}

// redHatProducts returns the Red Hat product streams an image's rpms may
// have come from, as lower-cased advisory qualifiers
// (enterprise_linux:9::baseos). Red Hat-built images record their
// repositories (content sets) in /root/buildinfo, and Red Hat's
// repository-to-CPE map turns those into products. An image without that
// record falls back to the release's core repositories.
func (db *DB) redHatProducts(a *asset.Asset) map[string]bool {
	set := map[string]bool{}
	for _, cs := range a.Platform.ContentSets {
		for _, cpe := range db.repoCPE[cs] {
			if q := cpeQualifier(cpe); q != "" {
				set[q] = true
			}
		}
	}
	if len(set) > 0 {
		return set
	}
	major, _, _ := strings.Cut(a.Platform.DistroVersion, ".")
	return coreRHEL(major)
}

// coreRHEL is the set of a RHEL release's core repositories, as advisory
// qualifiers.
func coreRHEL(major string) map[string]bool {
	set := map[string]bool{}
	switch major {
	case "":
	case "5", "6", "7":
		for _, v := range []string{"server", "client", "workstation", "computenode"} {
			set["enterprise_linux:"+major+"::"+v] = true
		}
	default:
		for _, r := range []string{"baseos", "appstream", "crb", "supplementary"} {
			set["enterprise_linux:"+major+"::"+r] = true
		}
	}
	return set
}

// cpeQualifier turns cpe:/a:redhat:enterprise_linux:9::baseos into the
// part after "Red Hat:" in an advisory's ecosystem.
func cpeQualifier(cpe string) string {
	for _, p := range []string{"cpe:/a:redhat:", "cpe:/o:redhat:"} {
		if rest, ok := strings.CutPrefix(cpe, p); ok {
			return strings.ToLower(rest)
		}
	}
	return ""
}

// loadRepoCPE reads Red Hat's repository-to-CPE map from the advisory
// directory. Missing is not an error: scoping falls back, and Coverage
// says so.
func (db *DB) loadRepoCPE(dir string) error {
	f, err := openFeed(filepath.Join(dir, redHatRepoCPEFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64<<20+1))
	if err != nil || len(raw) > 64<<20 {
		return fmt.Errorf("invalid or oversized repository map")
	}
	var doc struct {
		Data map[string]struct {
			CPEs []string `json:"cpes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%s: %w", redHatRepoCPEFile, err)
	}
	db.repoCPE = map[string][]string{}
	for repo, v := range doc.Data {
		db.repoCPE[repo] = v.CPEs
	}
	return nil
}

// modular reports whether an rpm version is a RHEL 8 module build. A module
// stream's fix (…module+el8.9.0+…) says nothing about the non-modular
// package of the same name, and the reverse.
func modular(v string) bool {
	return strings.Contains(v, ".module+") || strings.Contains(v, ".module_")
}

// buildLine names a separate line of builds of the same package: a RHEL 8
// module stream, Oracle's FIPS-certified builds (..._fips, epoch 10) or
// its Ksplice userspace builds (.ksplice1., epoch 2). A fix for one line
// says nothing about another, and the special lines' raised epochs would
// otherwise make every regular build compare as older.
func buildLine(v string) string {
	switch {
	case modular(v):
		return "module"
	case strings.HasSuffix(v, "_fips"):
		return "fips"
	case strings.Contains(v, ".ksplice"):
		return "ksplice"
	}
	return ""
}

// Coverage returns the gaps in what matching could check for an asset:
// rpm packages from a distribution no advisory feed covers, or a match that
// rests on an approximation. Each is a gap, because a clean result there
// has not been verified.
func (db *DB) Coverage(a *asset.Asset) []string {
	rpms := 0
	for _, p := range a.Packages {
		if p.Type == "rpm" {
			rpms++
		}
	}
	if rpms == 0 {
		return nil
	}
	d, ver := a.Platform.Distro, a.Platform.DistroVersion
	major, _, _ := strings.Cut(ver, ".")
	if len(rpmEcosystems(d)) == 0 && repoEcosystem(d, ver) == "" {
		name := d
		if name == "" {
			name = "an unidentified distribution"
		}
		return []string{fmt.Sprintf("%d rpm packages from %s %s were inventoried but not checked: Krino has no advisory feed for it yet "+
			"(supported: RHEL and UBI, CentOS, Rocky, AlmaLinux, SUSE Linux Enterprise, openSUSE, Amazon Linux 2 and 2023, Oracle Linux, Fedora)", rpms, name, ver)}
	}
	if len(db.rpmScopesFor(a)) == 0 {
		return []string{fmt.Sprintf("the %s release could not be determined from os-release, so its %d rpm packages were not checked", d, rpms)}
	}
	var gaps []string
	if redHatFamily(d) && db.vexWanted && db.vex == nil {
		gaps = append(gaps, "Red Hat's VEX data was not available, so vulnerabilities Red Hat has not fixed, has deferred or will not fix "+
			"were not checked for this image's rpm packages: only flaws with a released fix are reported")
	}
	switch d {
	case "fedora":
		gaps = append(gaps, fmt.Sprintf("Fedora does not record CVEs for every update: many fixes arrive as plain version upgrades that name none. "+
			"Its %d rpm packages were checked against the updates that do name CVEs, so treat a clean result as a lower bound", rpms))
	case "centos":
		gaps = append(gaps, fmt.Sprintf("CentOS %s has no security advisory feed of its own: its %d rpm packages were matched against RHEL %s advisories. "+
			"CentOS builds can be ahead of or behind RHEL's, so treat these results as approximate", ver, rpms, major))
	case "rhel":
		mapped := false
		for _, cs := range a.Platform.ContentSets {
			if len(db.repoCPE[cs]) > 0 {
				mapped = true
			}
		}
		switch {
		case len(a.Platform.ContentSets) == 0:
			gaps = append(gaps, fmt.Sprintf("this image does not record which Red Hat repositories its %d rpm packages came from (/root/buildinfo): "+
				"they were matched against RHEL %s BaseOS, AppStream and CRB advisories only, so packages from other Red Hat products "+
				"(OpenShift, Satellite, Software Collections ...) were not checked against their own advisories", rpms, major))
		case !mapped && db.repoCPE == nil:
			gaps = append(gaps, "Red Hat's repository-to-CPE map was not available, so this image's recorded repositories could not be used: "+
				"its rpm packages were matched against core RHEL advisories only")
		case !mapped:
			gaps = append(gaps, fmt.Sprintf("none of this image's Red Hat repositories (%s) appear in Red Hat's repository-to-CPE map: "+
				"its rpm packages were matched against core RHEL %s advisories only", strings.Join(a.Platform.ContentSets, ", "), major))
		}
	}
	return gaps
}

// evaluateRPM checks one advisory against one installed rpm and returns a
// finding per CVE it fixes. rpm distributions publish advisories (RHSA,
// ALSA, SUSE-SU), each fixing several CVEs; findings are per CVE because
// that is what exploitation data, CVE records and people speak about.
//
// Most rpm distributions name every binary an update ships, and some name
// only the source: so an advisory is matched by binary name first and,
// failing that, by source name; every binary from one source build shares
// its version, which is what is compared.
//
// Red Hat is the exception. It names the binaries a flaw is in and leaves
// out the ones built from the same source that do not have it: its fix
// for a flaw in vim's runtime files names vim-common and vim-enhanced, not
// vim-minimal. For Red Hat the binary name alone decides, as it does in
// Red Hat's own definitions.
func evaluateRPM(e Entry, p asset.Package, a *asset.Asset, scope rpmScope) []finding.Finding {
	if f := evaluateRPMAs(e, p, a, scope, p.Name); f != nil {
		return f
	}
	if strings.EqualFold(scope.base, string(EcoRedHat)) {
		return nil
	}
	for _, source := range sourceNames(p, scope.base) {
		if f := evaluateRPMAs(e, p, a, scope, source); f != nil {
			return f
		}
	}
	return nil
}

// gccSource matches the source of one of SUSE's numbered compilers.
var gccSource = regexp.MustCompile(`^gcc([0-9]{1,2})$`)

// sourceNames returns the source packages an advisory may name for this
// package, besides the package's own name: the source it was built from,
// and for SUSE's compiler runtime the compilers that came after.
//
// SUSE ships a numbered source for each compiler (gcc14, gcc15, gcc16) and
// builds the shared runtime (libgcc_s1, libstdc++6) only from the newest.
// A flaw fixed in gcc16 is fixed, for a system whose libgcc_s1 came from
// gcc14, by the libgcc_s1 that gcc16 builds; SUSE's advisory names gcc16
// and nothing else. Packages that carry the compiler's number in their
// name (gcc14, cpp14) are that compiler's own and are left to its own
// advisories.
func sourceNames(p asset.Package, base string) []string {
	if p.SourceName == "" {
		return nil
	}
	var out []string
	if p.SourceName != p.Name {
		out = append(out, p.SourceName)
	}
	if !strings.EqualFold(base, string(EcoSUSE)) && !strings.EqualFold(base, string(EcoOpenSUSE)) {
		return out
	}
	m := gccSource.FindStringSubmatch(p.SourceName)
	if m == nil || strings.Contains(p.Name, m[1]) {
		return out
	}
	n, _ := strconv.Atoi(m[1])
	for later := n + 1; later <= n+12; later++ {
		out = append(out, "gcc"+strconv.Itoa(later))
	}
	return out
}

func evaluateRPMAs(e Entry, p asset.Package, a *asset.Asset, scope rpmScope, name string) []finding.Finding {
	for _, aff := range e.Affected {
		if !strings.EqualFold(aff.Package.Name, name) {
			continue
		}
		base, q, _ := strings.Cut(aff.Package.Ecosystem, ":")
		if !strings.EqualFold(base, scope.base) || !scope.accept(q) {
			continue
		}
		if !sameModularity(aff.Ranges, p.Version) {
			continue
		}
		affected, fixedIn := inRange(aff.Ranges, aff.Versions, p)
		if !affected {
			continue
		}
		if !namedInTitle(e, p, name) {
			// A package shipped alongside the subject of an update (brotli
			// rebuilt in "Security update for curl") does not have the
			// subject's flaws.
			return nil
		}
		cves := advisoryCVEs(e)
		if len(cves) == 0 {
			if !securityAdvisory(e.ID) {
				return nil // a bug-fix or enhancement update, not a vulnerability
			}
			return []finding.Finding{build(e, p, a, fixedIn)}
		}
		var out []finding.Finding
		for _, cve := range cves {
			f := build(e, p, a, fixedIn)
			f.RuleID = cve
			if len(cves) > 1 {
				// The advisory's score is its worst CVE's. Copying it onto
				// every CVE would inflate the rest; each CVE's own record
				// supplies its score instead.
				f.Severity, f.Threat.CVSSBase, f.Threat.CVSSVector = finding.SeverityUnknown, 0, ""
			}
			out = append(out, f)
		}
		return out
	}
	return nil
}

// sameModularity keeps module-stream fixes for module builds and plain
// fixes for plain builds.
func sameModularity(ranges []struct {
	Type   string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced"`
		Fixed        string `json:"fixed"`
		LastAffected string `json:"last_affected"`
	} `json:"events"`
}, installed string) bool {
	for _, r := range ranges {
		for _, ev := range r.Events {
			if ev.Fixed != "" && buildLine(ev.Fixed) != buildLine(installed) {
				return false
			}
		}
	}
	return true
}

func advisoryCVEs(e Entry) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range append(append([]string{}, e.Upstream...), e.Aliases...) {
		if strings.HasPrefix(id, "CVE-") && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// securityAdvisory reports whether an advisory id is a security update
// rather than a bug-fix or enhancement one.
func securityAdvisory(id string) bool {
	for _, p := range []string{"RHSA-", "RLSA-", "ALSA-", "SUSE-SU-", "openSUSE-SU-", "FEDORA-", "ALAS", "ELSA-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// namedInTitle checks a SUSE advisory's title, which names the source
// packages whose flaws it fixes ("Security update for python3-libmount,
// util-linux, util-linux-systemd"). Other packages in the advisory are
// shipped with it, not fixed by it. A title that does not list package
// names ("Security update for the Linux Kernel") filters nothing, and
// other vendors' titles are not read.
func namedInTitle(e Entry, p asset.Package, matched string) bool {
	if !strings.HasPrefix(e.ID, "SUSE-") && !strings.HasPrefix(e.ID, "openSUSE-") {
		return true
	}
	_, list, ok := strings.Cut(e.Summary, " update for ")
	if !ok {
		return true
	}
	list = strings.ReplaceAll(list, " and ", ", ")
	var names []string
	for _, n := range strings.Split(list, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if strings.ContainsAny(n, " ") {
			return true // prose, not a package list
		}
		names = append(names, n)
	}
	for _, n := range names {
		n = strings.ToLower(n)
		for _, have := range []string{strings.ToLower(p.Name), strings.ToLower(p.SourceName), strings.ToLower(matched)} {
			// Titles use the family name; the source may extend it
			// ("boost" built as boost-base, "rpm" as rpm-ndb).
			if have != "" && (have == n || strings.HasPrefix(have, n+"-")) {
				return true
			}
		}
	}
	return len(names) == 0
}

// matchRPM matches one rpm through each scope in order. Within a scope the
// latest fix for a CVE wins (a first fix, then a complete one); a later
// scope only adds CVEs the earlier ones did not mention.
func (db *DB) matchRPM(p asset.Package, a *asset.Asset, scopes []rpmScope) []finding.Finding {
	var out []finding.Finding
	seen := map[string]bool{}
	for _, scope := range scopes {
		best := map[string]finding.Finding{}
		mentioned := map[string]bool{}
		candidates := db.lookup(scope.base + "|" + strings.ToLower(p.Name))
		for _, source := range sourceNames(p, scope.base) {
			candidates = append(candidates[:len(candidates):len(candidates)], db.lookup(scope.base+"|"+strings.ToLower(source))...)
		}
		for _, e := range candidates {
			if inScope(e, p, scope) {
				for _, c := range advisoryCVEs(e) {
					mentioned[c] = true
				}
			}
			for _, f := range evaluateRPM(e, p, a, scope) {
				if seen[f.RuleID] {
					continue
				}
				if prev, ok := best[f.Key()]; !ok || Compare("rpm", f.FixedVersion, prev.FixedVersion) > 0 {
					best[f.Key()] = f
				}
			}
		}
		for _, f := range best {
			out = append(out, f)
		}
		for c := range mentioned {
			seen[c] = true
		}
	}
	if redHatFamily(a.Platform.Distro) && (db.vex != nil || db.ovalFor(a) != nil) {
		out = append(out, db.matchVEX(p, a, db.vexProducts(a), seen)...)
	}
	return out
}

// inScope reports whether an advisory covers this package (by binary or
// source name) in this scope, whether or not the installed version is
// affected: a distribution advisory that says "fixed in a version you
// already have" settles the CVE for later scopes too.
func inScope(e Entry, p asset.Package, scope rpmScope) bool {
	names := append([]string{p.Name}, sourceNames(p, scope.base)...)
	for _, aff := range e.Affected {
		if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(aff.Package.Name, n) }) {
			continue
		}
		base, q, _ := strings.Cut(aff.Package.Ecosystem, ":")
		if strings.EqualFold(base, scope.base) && scope.accept(q) {
			return true
		}
	}
	return false
}
