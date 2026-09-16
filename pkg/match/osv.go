package match

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

// OSVBaseURL hosts the per-ecosystem archives. They are plain zip files, which
// is what makes the offline and air-gapped paths the same code path as the
// online one: fetch the archive anywhere, carry it in, load it.
const OSVBaseURL = "https://osv-vulnerabilities.storage.googleapis.com"

// Ecosystem is an OSV ecosystem archive name.
type Ecosystem string

const (
	EcoDebian Ecosystem = "Debian"
	EcoUbuntu Ecosystem = "Ubuntu"
	EcoAlpine Ecosystem = "Alpine"
	EcoNPM    Ecosystem = "npm"
	EcoPyPI   Ecosystem = "PyPI"
	EcoMaven  Ecosystem = "Maven"
	EcoRocky  Ecosystem = "Rocky Linux"
	EcoAlma   Ecosystem = "AlmaLinux"
	EcoRedHat Ecosystem = "Red Hat"
)

// EcosystemsFor returns the archives needed to match an asset's inventory,
// so a scan downloads what it needs rather than everything.
func EcosystemsFor(a *asset.Asset) []Ecosystem {
	seen := map[Ecosystem]bool{}
	var out []Ecosystem
	add := func(e Ecosystem) {
		if e != "" && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	for _, p := range a.Packages {
		switch p.Type {
		case "deb":
			switch a.Platform.Distro {
			case "ubuntu":
				add(EcoUbuntu)
			default:
				add(EcoDebian)
			}
		case "apk":
			add(EcoAlpine)
		case "npm":
			add(EcoNPM)
		case "python":
			add(EcoPyPI)
		case "java":
			add(EcoMaven)
		case "rpm":
			switch a.Platform.Distro {
			case "rocky":
				add(EcoRocky)
			case "almalinux":
				add(EcoAlma)
			default:
				add(EcoRedHat)
			}
		}
	}
	return out
}

// Fetch downloads the archives for the given ecosystems into cacheDir, and
// returns the feed state so a scan can report how current its data was. An
// archive that is already present and younger than maxAge is not re-fetched.
//
// prior is the state from the last run, which is what makes "the data moved"
// distinguishable from "we downloaded it again". Snapshots are digests of the
// archive content, so LastChange advances only when the bytes differ; without
// that, every poll looks like a change and re-evaluation degenerates into the
// rescan it was meant to replace. Pass nil on a first run.
func Fetch(ctx context.Context, cacheDir string, ecos []Ecosystem, maxAge time.Duration, prior []feed.State) ([]feed.State, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}
	was := map[string]feed.State{}
	for _, s := range prior {
		if s.SourceID == "osv" {
			was[s.Scope] = s
		}
	}

	var states []feed.State
	for _, eco := range ecos {
		path := archivePath(cacheDir, eco)
		before := was[string(eco)]
		state := feed.State{SourceID: "osv", Scope: string(eco)}

		if fi, err := os.Stat(path); err == nil && time.Since(fi.ModTime()) < maxAge {
			// Still within the re-download window. The copy on disk is the copy
			// we used, so it counts as a successful check of that content.
			state.LastSuccess = fi.ModTime().UTC()
			state.LastAttempt = state.LastSuccess
		} else {
			state.LastAttempt = time.Now().UTC()
			if err := download(ctx, archiveURL(eco), path); err != nil {
				state.ConsecutiveFailures = before.ConsecutiveFailures + 1
				state.LastError = err.Error()
				// A failed refresh does not erase the copy we still have, and
				// saying otherwise would turn a stale answer into a missing one.
				state.LastSuccess = before.LastSuccess
				state.Snapshot = before.Snapshot
				state.LastChange = before.LastChange
				states = append(states, state)
				// One unavailable ecosystem is a gap in this scan, not a reason
				// to abandon the others — but it is reported, never swallowed.
				continue
			}
			state.LastSuccess = state.LastAttempt
		}

		digest, err := digestOf(path)
		if err != nil {
			state.ConsecutiveFailures = before.ConsecutiveFailures + 1
			state.LastError = err.Error()
			state.LastSuccess = before.LastSuccess
			state.Snapshot = before.Snapshot
			state.LastChange = before.LastChange
			states = append(states, state)
			continue
		}
		state.Snapshot = digest

		switch {
		case before.Snapshot == "":
			// First sight of this archive. Everything in it is new to us, which
			// is not the same as new to the world — callers distinguish them.
			state.LastChange = state.LastSuccess
		case before.Snapshot == digest:
			state.LastChange = before.LastChange
		default:
			state.LastChange = state.LastSuccess
		}
		states = append(states, state)
	}
	return states, nil
}

// digestOf is the content identity of an archive. The result is cached in a
// sidecar keyed to the file's size and modification time, because hashing a
// few hundred megabytes on every scan to learn that nothing changed is its own
// kind of waste.
func digestOf(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	stamp := fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
	sidecar := path + ".digest"

	if raw, err := os.ReadFile(sidecar); err == nil {
		if cached, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), stamp+" "); ok {
			return cached, nil
		}
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	digest := fmt.Sprintf("sha256:%x", h.Sum(nil))
	// A failed sidecar write costs a rehash next time and nothing else.
	_ = os.WriteFile(sidecar, []byte(stamp+" "+digest+"\n"), 0o644)
	return digest, nil
}

// baseURL is a variable so tests can point the fetcher at a local server. The
// download and digest paths are where "the data moved" is decided, and testing
// that against the real archive host would make the test a network check.
var baseURL = OSVBaseURL

func archiveURL(eco Ecosystem) string {
	return fmt.Sprintf("%s/%s/all.zip", baseURL, strings.ReplaceAll(string(eco), " ", "%20"))
}

func archivePath(dir string, eco Ecosystem) string {
	return filepath.Join(dir, strings.ReplaceAll(string(eco), " ", "-")+".zip")
}

func download(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	// Written to a temporary file and renamed, so an interrupted download never
	// becomes a half-parsed database that silently misses advisories.
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dest)
}

// DB is an in-memory index of advisories, keyed by ecosystem and package name.
type DB struct {
	byPackage map[string][]Entry
	Count     int
	Loaded    []Ecosystem
	// Content is the digest of the advisories actually parsed, per ecosystem.
	//
	// This is a different question from the digest of the archive. OSV
	// regenerates the zip on a schedule, so its bytes change whether or not any
	// advisory did; trusting that as a change signal would re-match the whole
	// estate every hour to discover nothing moved, which is the scheduled
	// rescan this is meant to replace. Digesting the records instead answers
	// the question that matters: did the advisories change?
	Content map[Ecosystem]string
}

// Entry is the part of an OSV record this matcher uses.
type Entry struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Modified string   `json:"modified"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			Purl      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
		Versions          []string        `json:"versions"`
		DatabaseSpecific  json.RawMessage `json:"database_specific"`
		EcosystemSpecific json.RawMessage `json:"ecosystem_specific"`
	} `json:"affected"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

// Load reads the archives in cacheDir into an index.
func Load(cacheDir string, ecos []Ecosystem) (*DB, error) {
	db := &DB{byPackage: map[string][]Entry{}, Content: map[Ecosystem]string{}}
	for _, eco := range ecos {
		zr, err := zip.OpenReader(archivePath(cacheDir, eco))
		if err != nil {
			if os.IsNotExist(err) {
				continue // Fetch already reported this as a gap.
			}
			return nil, err
		}
		var stamps []string
		err = func() error {
			defer zr.Close()
			for _, f := range zr.File {
				if !strings.HasSuffix(f.Name, ".json") {
					continue
				}
				rc, err := f.Open()
				if err != nil {
					return err
				}
				var e Entry
				err = json.NewDecoder(rc).Decode(&e)
				rc.Close()
				if err != nil {
					continue // one malformed record is not a failed database
				}
				for _, aff := range e.Affected {
					key := indexKey(aff.Package.Ecosystem, aff.Package.Name)
					db.byPackage[key] = append(db.byPackage[key], e)
				}
				// The record's own modified timestamp is what OSV moves when an
				// advisory is edited, so identity plus modified is the whole
				// content signal without re-hashing every advisory body.
				stamps = append(stamps, e.ID+"@"+e.Modified)
				db.Count++
			}
			return nil
		}()
		if err != nil {
			return nil, err
		}
		// Sorted, because zip iteration order is not a property of the data.
		sort.Strings(stamps)
		h := sha256.New()
		for _, st := range stamps {
			fmt.Fprintln(h, st)
		}
		db.Content[eco] = fmt.Sprintf("sha256:%x", h.Sum(nil))
		db.Loaded = append(db.Loaded, eco)
	}
	return db, nil
}

// Reconcile replaces the archive-level snapshot in fetched state with the
// digest of the advisories actually parsed, and recomputes LastChange against
// the caller's previous state.
//
// Fetch can only see the bytes it downloaded, and OSV regenerates its archives
// whether or not anything inside them changed. Recording that as the snapshot
// would make every poll look like a data change. What the findings were
// matched against is the parsed record set, so that is what gets recorded.
//
// State for a scope that failed to refresh is passed through untouched: it has
// nothing parsed to describe, and overwriting its snapshot would erase the
// record of which copy the stale answers came from.
func Reconcile(fetched []feed.State, db *DB, prior []feed.State, now time.Time) []feed.State {
	if db == nil {
		return fetched
	}
	was := map[string]feed.State{}
	for _, s := range prior {
		was[s.SourceID+"/"+s.Scope] = s
	}

	out := make([]feed.State, 0, len(fetched))
	for _, s := range fetched {
		content, ok := db.Content[Ecosystem(s.Scope)]
		if s.SourceID != "osv" || !ok || s.ConsecutiveFailures > 0 {
			out = append(out, s)
			continue
		}
		before := was[s.SourceID+"/"+s.Scope]
		s.Snapshot = content
		switch {
		case before.Snapshot == "":
			s.LastChange = now
		case before.Snapshot == content:
			s.LastChange = before.LastChange
		default:
			s.LastChange = now
		}
		out = append(out, s)
	}
	return out
}

// indexKey normalises the ecosystem to its base name, because OSV qualifies it
// with a release ("Debian:12", "Alpine:v3.20") and the release is checked at
// match time rather than at index time.
func indexKey(ecosystem, name string) string {
	base, _, _ := strings.Cut(ecosystem, ":")
	return strings.ToLower(base) + "|" + strings.ToLower(name)
}

// Match returns the findings for an asset's packages.
func (db *DB) Match(a *asset.Asset) []finding.Finding {
	var out []finding.Finding
	release := releaseOf(a)

	for _, p := range a.Packages {
		eco := osvEcosystem(p, a)
		if eco == "" {
			continue
		}
		for _, e := range db.byPackage[indexKey(eco, p.Name)] {
			if f, ok := evaluate(e, p, a, eco, release); ok {
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return dedupe(out)
}

func osvEcosystem(p asset.Package, a *asset.Asset) string {
	switch p.Type {
	case "deb":
		if a.Platform.Distro == "ubuntu" {
			return "Ubuntu"
		}
		return "Debian"
	case "apk":
		return "Alpine"
	case "npm":
		return "npm"
	case "python":
		return "PyPI"
	case "java":
		return "Maven"
	case "rpm":
		return "Red Hat"
	}
	return ""
}

// releaseOf is the distro release an OS package belongs to. Advisories are
// per-release: a fix that landed in Debian 12 says nothing about Debian 11.
func releaseOf(a *asset.Asset) string {
	if a.Platform.DistroVersion == "" {
		return ""
	}
	if a.Platform.Distro == "alpine" {
		// Alpine advisories are written against the minor branch, v3.20.
		parts := strings.Split(a.Platform.DistroVersion, ".")
		if len(parts) >= 2 {
			return "v" + parts[0] + "." + parts[1]
		}
	}
	return a.Platform.DistroVersion
}

func evaluate(e Entry, p asset.Package, a *asset.Asset, eco, release string) (finding.Finding, bool) {
	for _, aff := range e.Affected {
		if !strings.EqualFold(aff.Package.Name, p.Name) {
			continue
		}
		base, rel, _ := strings.Cut(aff.Package.Ecosystem, ":")
		if !strings.EqualFold(base, eco) {
			continue
		}
		// An advisory for another release of the same distro does not apply
		// here, and treating it as if it did is a false positive with a very
		// confident tone.
		if rel != "" && release != "" && !strings.EqualFold(rel, release) {
			continue
		}

		affected, fixedIn := inRange(aff.Ranges, aff.Versions, p)
		if !affected {
			continue
		}
		f := build(e, p, a, fixedIn)
		applyUrgency(&f, aff.EcosystemSpecific)
		return f, true
	}
	return finding.Finding{}, false
}

// inRange decides whether a version falls inside an advisory's affected range.
// OSV ranges are half-open: affected from "introduced" up to but excluding
// "fixed", or through "last_affected" inclusive.
func inRange(ranges []struct {
	Type   string `json:"type"`
	Events []struct {
		Introduced   string `json:"introduced"`
		Fixed        string `json:"fixed"`
		LastAffected string `json:"last_affected"`
	} `json:"events"`
}, versions []string, p asset.Package) (bool, string) {
	for _, v := range versions {
		if v == p.Version {
			return true, ""
		}
	}

	for _, r := range ranges {
		if strings.EqualFold(r.Type, "GIT") {
			continue // commit ranges say nothing about a packaged version
		}
		var open bool
		var fixedIn string
		for _, ev := range r.Events {
			switch {
			case ev.Introduced != "":
				if ev.Introduced == "0" || Compare(p.Type, p.Version, ev.Introduced) >= 0 {
					open = true
				}
			case ev.Fixed != "":
				if open && Compare(p.Type, p.Version, ev.Fixed) < 0 {
					return true, ev.Fixed
				}
				if open && Compare(p.Type, p.Version, ev.Fixed) >= 0 {
					open = false
				}
				fixedIn = ev.Fixed
			case ev.LastAffected != "":
				if open && Compare(p.Type, p.Version, ev.LastAffected) <= 0 {
					return true, ""
				}
				open = false
			}
		}
		if open {
			// Introduced with no fix yet: affected, and there is nothing to
			// upgrade to.
			return true, ""
		}
		_ = fixedIn
	}
	return false, ""
}

// applyUrgency reads the distro's own view of a CVE. Debian tags records with
// an urgency, and "unimportant" means it has assessed the issue and decided it
// does not warrant a security update — a minor tool, a theoretical attack, a
// configuration nobody ships. Reporting those at the same weight as the rest is
// the noise this whole tool exists to remove, so the assessment is carried into
// the finding rather than discarded.
func applyUrgency(f *finding.Finding, ecosystemSpecific json.RawMessage) {
	if len(ecosystemSpecific) == 0 {
		return
	}
	var spec struct {
		Urgency string `json:"urgency"`
	}
	if err := json.Unmarshal(ecosystemSpecific, &spec); err != nil || spec.Urgency == "" {
		return
	}
	switch strings.ToLower(spec.Urgency) {
	case "unimportant":
		f.Description = "The distribution has assessed this issue and marked it unimportant: it does not warrant a security update in this release."
		if severityRank(f.Severity) > severityRank(finding.SeverityLow) {
			f.Severity = finding.SeverityLow
		}
	case "end-of-life":
		f.Description = "This package is end-of-life in this release: the distribution will not issue further security updates for it."
		// A known fix outranks the urgency tag. An advisory that names the
		// version carrying the fix has answered the question, whatever the
		// distro's triage queue says about the rest of the package.
		if f.FixedVersion == "" {
			f.FixState = finding.FixStateWontFix
		}
	case "not yet assigned":
		f.Description = "The distribution has not yet assessed this issue, so there is no vendor judgement to weigh yet."
		if f.FixedVersion == "" {
			f.FixState = finding.FixStateUnderAnalysis
		}
	}
}

func severityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 5
	case finding.SeverityHigh:
		return 4
	case finding.SeverityMedium:
		return 3
	case finding.SeverityLow:
		return 2
	case finding.SeverityNone:
		return 1
	}
	return 0
}

func build(e Entry, p asset.Package, a *asset.Asset, fixedIn string) finding.Finding {
	f := finding.Finding{
		ID:       e.ID,
		Category: finding.CategoryVulnerability,
		RuleID:   preferCVE(e),
		Title:    e.Summary,
		Asset:    a.ID,
		Package: &finding.PackageRef{
			AssetID:   a.ID,
			PackageID: p.ID,
			Name:      p.Name,
			Version:   p.Version,
			Type:      p.Type,
			PURL:      p.PURL,
		},
		Feed:         "osv",
		FixedVersion: fixedIn,
	}
	if fixedIn != "" {
		f.FixState = finding.FixStateFixed
	} else {
		f.FixState = finding.FixStateNotFixed
	}
	f.Severity, f.Threat.CVSSBase, f.Threat.CVSSVector = severity(e)
	return f
}

// cveEmbedded matches ids like DEBIAN-CVE-2016-2781 or UBUNTU-CVE-2024-1234,
// which is how the distro feeds key their records.
var cveEmbedded = regexp.MustCompile(`(CVE-\d{4}-\d{4,})`)

// preferCVE picks the identifier people recognise. Distro records are keyed by
// their own ids, and the Debian feed in particular carries no aliases at all —
// so the CVE has to be read out of the id. A report full of DEBIAN-CVE-…
// numbers is one nobody can cross-reference against KEV, EPSS or a vendor page.
func preferCVE(e Entry) string {
	if strings.HasPrefix(e.ID, "CVE-") {
		return e.ID
	}
	for _, a := range e.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	if m := cveEmbedded.FindStringSubmatch(e.ID); m != nil {
		return m[1]
	}
	return e.ID
}

// severity reads the CVSS vector OSV carries and scores it. The vector is kept
// alongside the number so anyone can check the arithmetic.
func severity(e Entry) (finding.Severity, float64, string) {
	for _, s := range e.Severity {
		switch strings.ToUpper(s.Type) {
		case "CVSS_V3":
			score, ok := CVSS31BaseScore(s.Score)
			if !ok {
				continue
			}
			return severityFor(score), score, s.Score
		}
	}
	// No vector: report the absence rather than inventing a number. The
	// prioritization engine treats unknown severity as unknown.
	return finding.SeverityUnknown, 0, ""
}

func severityFor(score float64) finding.Severity {
	switch {
	case score >= 9.0:
		return finding.SeverityCritical
	case score >= 7.0:
		return finding.SeverityHigh
	case score >= 4.0:
		return finding.SeverityMedium
	case score > 0:
		return finding.SeverityLow
	}
	return finding.SeverityNone
}

// dedupe collapses the same CVE reported against the same package twice, which
// happens when an advisory lists several affected entries that all match.
func dedupe(in []finding.Finding) []finding.Finding {
	seen := map[string]bool{}
	out := in[:0]
	for _, f := range in {
		if seen[f.Key()] {
			continue
		}
		seen[f.Key()] = true
		out = append(out, f)
	}
	return out
}
