// Package feed tracks vulnerability data sources and how fresh the local copy
// of each one is.
//
// A scanner is only as good as the day its data was pulled, and stale data
// fails silently: the scan runs, the report looks normal, and the finding that
// would have mattered simply is not there. So freshness is modelled as
// first-class state with per-source expectations, surfaced in every report, and
// able to fail a pipeline on its own.
//
// Cadence differs enormously by source and it is not safe to average them. A
// malicious npm package is dangerous for hours; Microsoft ships on Patch
// Tuesday but also out of band; EPSS rescores daily; Red Hat publishes
// continuously. Each source therefore carries its own poll interval and its own
// staleness budget.
package feed

import "time"

// Kind separates data used for detection from data used only for ranking.
// Mixing them is how a scanner ends up ranking on CVSS by accident.
type Kind string

const (
	// KindAdvisory is matching data: what is vulnerable.
	KindAdvisory Kind = "advisory"
	// KindThreat is exploitation intelligence: EPSS, KEV. Ranking only.
	KindThreat Kind = "threat"
	// KindSupplyChain is malicious-package and typosquat data, where the useful
	// response window is hours rather than weeks.
	KindSupplyChain Kind = "supply_chain"
	// KindLifecycle is end-of-life and support data.
	KindLifecycle Kind = "lifecycle"
)

// Authority is who publishes the data, which decides how much weight a match
// from it carries.
type Authority string

const (
	// AuthorityVendor is the party that ships the software and therefore knows
	// its own backports and servicing state.
	AuthorityVendor Authority = "vendor"
	// AuthorityAggregator is a curated aggregation (OSV, GHSA).
	AuthorityAggregator Authority = "aggregator"
	// AuthorityGovernment is CISA and similar.
	AuthorityGovernment Authority = "government"
	// AuthorityCommunity is everything else.
	AuthorityCommunity Authority = "community"
)

// Source is one upstream data feed.
type Source struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      Kind      `json:"kind"`
	Authority Authority `json:"authority"`
	URL       string    `json:"url,omitempty"`

	// Ecosystems this source speaks for. Empty means all.
	Ecosystems []string `json:"ecosystems,omitempty"`

	// Cadence is how often to check upstream. It is the check interval, not the
	// publication interval: MSRC publishes monthly but ships out-of-band fixes,
	// and finding one of those four weeks late is the failure this guards.
	Cadence time.Duration `json:"cadence"`

	// MaxStaleness is how old the local copy may get before scans using it are
	// no longer trustworthy. Past this, reports say so and CI can fail.
	MaxStaleness time.Duration `json:"max_staleness"`

	// Incremental is true when the source supports fetching only what changed
	// (Red Hat's changes.csv, the NVD 2.0 API's lastModStartDate, ETag on the
	// OSV ecosystem archives). Incremental sources can be polled aggressively;
	// full-download sources cannot.
	Incremental bool `json:"incremental"`

	// RequiresKey marks sources with credentialed or rate-limited access. NVD
	// without an API key is rate-limited hard enough to make a full sync take
	// hours, which is its own kind of staleness.
	RequiresKey bool `json:"requires_key,omitempty"`

	// Notes carries the operational caveat that would otherwise be lost.
	Notes string `json:"notes,omitempty"`
}

const (
	hour = time.Hour
	day  = 24 * time.Hour
)

// DefaultSources is the shipped feed set. Cadences reflect how fast each source
// actually moves and how much damage lag on it does.
func DefaultSources() []Source {
	return []Source{
		{
			ID: "redhat-csaf", Name: "Red Hat CSAF/VEX", Kind: KindAdvisory, Authority: AuthorityVendor,
			URL:     "https://security.access.redhat.com/data/csaf/v2/",
			Cadence: hour, MaxStaleness: 2 * day, Incremental: true,
			Notes: "changes.csv gives a cheap delta; authoritative for RHEL, UBI and OpenShift, including not_affected and fix_deferred",
		},
		{
			ID: "debian-tracker", Name: "Debian security tracker", Kind: KindAdvisory, Authority: AuthorityVendor,
			URL:     "https://security-tracker.debian.org/tracker/data/json",
			Cadence: 6 * hour, MaxStaleness: 2 * day,
			Ecosystems: []string{"deb"},
			Notes:      "the Debian security team's own record of which package is affected in which release, including the ones it has decided are not; read whole, and authoritative for the releases Debian still supports",
		},
		{
			ID: "msrc", Name: "Microsoft Security Update Guide (CVRF/CSAF)", Kind: KindAdvisory, Authority: AuthorityVendor,
			URL:     "https://api.msrc.microsoft.com/cvrf/v3.0/",
			Cadence: 6 * hour, MaxStaleness: 2 * day,
			Notes: "monthly Patch Tuesday cadence plus out-of-band releases; carries KB-to-build mapping and supersedence, which nothing else does",
		},
		{
			ID: "osv", Name: "OSV.dev", Kind: KindAdvisory, Authority: AuthorityAggregator,
			URL:     "https://osv-vulnerabilities.storage.googleapis.com/",
			Cadence: hour, MaxStaleness: day, Incremental: true,
			Ecosystems: []string{"npm", "pypi", "golang", "maven", "nuget", "crates", "rubygems", "packagist"},
			Notes:      "per-ecosystem zips with ETag support; offline archives make air-gapped sync straightforward",
		},
		{
			ID: "ghsa", Name: "GitHub Security Advisories", Kind: KindAdvisory, Authority: AuthorityAggregator,
			Cadence: hour, MaxStaleness: day, Incremental: true, RequiresKey: true,
			Ecosystems: []string{"npm", "pypi", "golang", "maven", "nuget", "rubygems", "composer"},
		},
		{
			ID: "alpine-secdb", Name: "Alpine secdb", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 6 * hour, MaxStaleness: 3 * day, Ecosystems: []string{"apk"},
		},
		{
			ID: "debian-oval", Name: "Debian Security Tracker / OVAL", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 6 * hour, MaxStaleness: 3 * day, Ecosystems: []string{"deb"},
		},
		{
			ID: "ubuntu-oval", Name: "Ubuntu OVAL", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 6 * hour, MaxStaleness: 3 * day, Ecosystems: []string{"deb"},
		},
		{
			ID: "suse-oval", Name: "SUSE OVAL", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 12 * hour, MaxStaleness: 3 * day, Ecosystems: []string{"rpm"},
		},
		{
			ID: "amazon-alas", Name: "Amazon Linux ALAS", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 12 * hour, MaxStaleness: 3 * day, Ecosystems: []string{"rpm"},
		},
		{
			ID: "wolfi", Name: "Wolfi/Chainguard secdb", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 6 * hour, MaxStaleness: 2 * day, Ecosystems: []string{"apk"},
			Notes: "fast-moving distro; a day of lag here is several package generations",
		},
		{
			ID: "go-vulndb", Name: "Go vulnerability database", Kind: KindAdvisory, Authority: AuthorityVendor,
			Cadence: 6 * hour, MaxStaleness: 2 * day, Ecosystems: []string{"golang"},
			Notes: "backs govulncheck's symbol-level reachability, which is real reachability rather than a heuristic",
		},
		{
			ID: "nvd", Name: "NVD (CVE/CPE)", Kind: KindAdvisory, Authority: AuthorityGovernment,
			URL:     "https://services.nvd.nist.gov/rest/json/cves/2.0",
			Cadence: 2 * hour, MaxStaleness: 7 * day, Incremental: true, RequiresKey: true,
			Notes: "fallback only; enrichment backlog makes it unreliable as a primary source, and without an API key a full sync is rate-limited into hours",
		},
		{
			ID: "epss", Name: "FIRST EPSS", Kind: KindThreat, Authority: AuthorityCommunity,
			URL:     "https://epss.empiricalsecurity.com/",
			Cadence: 6 * hour, MaxStaleness: 3 * day,
			Notes: "rescored daily; ranking input only, never a detection source",
		},
		{
			ID: "cisa-kev", Name: "CISA Known Exploited Vulnerabilities", Kind: KindThreat, Authority: AuthorityGovernment,
			URL:     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			Cadence: 2 * hour, MaxStaleness: 2 * day,
			Notes: "a KEV addition promotes findings to act_now immediately, so lag here directly delays response",
		},
		{
			ID: "euvd", Name: "EU Vulnerability Database (ENISA), exploited vulnerabilities", Kind: KindThreat, Authority: AuthorityGovernment,
			URL:     "https://euvdservices.enisa.europa.eu/api/",
			Cadence: 12 * hour, MaxStaleness: 2 * day,
			Notes: "the vulnerabilities ENISA marks as exploited, with their EUVD numbers; ranking input only, never a detection source",
		},
		{
			ID: "cve-records", Name: "CVE records with CISA vulnrichment (SSVC, CWE, CVSS)", Kind: KindThreat, Authority: AuthorityGovernment,
			URL:     "https://cveawg.mitre.org/api/cve/",
			Cadence: day, MaxStaleness: 7 * day,
			Notes: "CISA's SSVC assessment per CVE: exploitation, automatable, technical impact; read per CVE and cached, so a stale cache means stale exploitation status",
		},
		{
			ID: "ossf-malicious", Name: "OSSF malicious packages", Kind: KindSupplyChain, Authority: AuthorityCommunity,
			Cadence: 30 * time.Minute, MaxStaleness: 12 * hour,
			Notes: "the useful response window for a malicious package is hours; this is the one feed where daily is already too slow",
		},
		{
			ID: "eol", Name: "End-of-life / support data", Kind: KindLifecycle, Authority: AuthorityCommunity,
			Cadence: day, MaxStaleness: 14 * day,
			Notes: "unsupported versions are a finding in their own right, not only a CVE multiplier",
		},
	}
}

// SourceByID indexes a source set.
func SourceByID(sources []Source) map[string]Source {
	idx := make(map[string]Source, len(sources))
	for _, s := range sources {
		idx[s.ID] = s
	}
	return idx
}
