package match

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/redhatvex"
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
	// EcoGo covers Go modules and the Go standard library. Its records name
	// the vulnerable functions, which is what lets a Go binary be checked for
	// whether it contains the flaw at all, not only the module.
	EcoGo Ecosystem = "Go"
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
		if upstreamSkipped(p) {
			continue
		}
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
		case "golang":
			add(EcoGo)
		case "rpm":
			for _, e := range rpmEcosystems(a.Platform.Distro) {
				add(e)
			}
			add(repoEcosystem(a.Platform.Distro, a.Platform.DistroVersion))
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
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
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
		if !ecosystemName.MatchString(string(eco)) {
			return nil, errors.New("invalid feed ecosystem")
		}
		if fromRepos(eco) {
			var before feed.State
			for _, s := range prior {
				if (s.SourceID == "updateinfo" || s.SourceID == "oracle-oval" || s.SourceID == "fedora-bodhi") && s.Scope == string(eco) {
					before = s
				}
			}
			states = append(states, fetchRepoAdvisories(ctx, cacheDir, eco, maxAge, before))
			continue
		}
		path := archivePath(cacheDir, eco)
		before := was[string(eco)]
		state := feed.State{SourceID: "osv", Scope: string(eco)}

		if fi, ok := cachedArchive(path, maxAge); ok {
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
	for _, eco := range ecos {
		if eco == EcoDebian {
			// Debian's own tracker answers for the releases it still
			// supports. The OSV archive above stays for the rest.
			var before feed.State
			for _, s := range prior {
				if s.SourceID == debianTrackerFeed && s.Scope == string(eco) {
					before = s
				}
			}
			states = append(states, fetchDebianTracker(ctx, cacheDir, maxAge, before))
		}
		if eco == EcoRedHat {
			states = append(states, fetchAux(ctx, cacheDir, redHatRepoCPEFile, redHatRepoCPEURL, "redhat", "repository-to-cpe", maxAge, prior))
		}
	}
	return states, nil
}

// redHatRepoCPEURL is a variable so tests can serve the map locally.
var redHatRepoCPEURL = RedHatRepoCPEURL

// fetchAux keeps a supporting file (not an OSV archive) current, with the
// same rules as an archive: refetched after maxAge, a failed refresh keeps
// the copy already held, and the result is reported as feed state.
func fetchAux(ctx context.Context, dir, file, url, source, scope string, maxAge time.Duration, prior []feed.State) feed.State {
	var before feed.State
	for _, s := range prior {
		if s.SourceID == source && s.Scope == scope {
			before = s
		}
	}
	path := filepath.Join(dir, file)
	st := feed.State{SourceID: source, Scope: scope}
	if fi, ok := cachedArchive(path, maxAge); ok {
		st.LastSuccess, st.LastAttempt = fi.ModTime().UTC(), fi.ModTime().UTC()
	} else {
		st.LastAttempt = time.Now().UTC()
		if err := download(ctx, url, path); err != nil {
			st.ConsecutiveFailures = before.ConsecutiveFailures + 1
			st.LastError = err.Error()
			st.LastSuccess, st.Snapshot, st.LastChange = before.LastSuccess, before.Snapshot, before.LastChange
			return st
		}
		st.LastSuccess = st.LastAttempt
	}
	digest, err := digestOf(path)
	if err != nil {
		st.LastError = err.Error()
		st.ConsecutiveFailures = before.ConsecutiveFailures + 1
		st.LastSuccess, st.Snapshot, st.LastChange = before.LastSuccess, before.Snapshot, before.LastChange
		return st
	}
	st.Snapshot = digest
	st.LastChange = st.LastSuccess
	if before.Snapshot == digest {
		st.LastChange = before.LastChange
	}
	return st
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
	client := http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 || next.URL.Scheme != via[0].URL.Scheme || next.URL.Host != via[0].URL.Host || next.URL.User != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := client.Do(req)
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
	if err := copyBounded(tmp, resp.Body, maxArchiveBytes); err != nil {
		return errors.Join(err, tmp.Close())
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
	// bundles maps a distro advisory id (DSA-5611-1) to the CVEs it covers.
	bundles map[string][]string
	// repoCPE is Red Hat's repository-to-CPE map, when the Red Hat archive
	// was loaded: content set -> product CPEs.
	repoCPE map[string][]string
	// vex is Red Hat's VEX index of unfixed packages; vexWanted records
	// whether the caller asked for it.
	vex       *redhatvex.Index
	vexWanted bool
}

// Entry is the part of an OSV record this matcher uses.
type Entry struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	// Upstream lists the records a distro advisory bundles: a Debian DSA
	// names the CVEs it fixes here.
	Upstream []string `json:"upstream"`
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
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`

	// feed names where the record was read from, when that is not OSV.
	feed string
}

// Load reads the archives in cacheDir into an index.
func Load(cacheDir string, ecos []Ecosystem) (*DB, error) {
	return LoadFor(cacheDir, ecos, nil)
}

// LoadFor reads the archives in cacheDir into an index, keeping for the
// ecosystems named in releases only the advisories for those releases.
//
// A distribution's archive covers every release it has ever supported.
// Ubuntu's expands to nearly 10 GiB and would need more memory than most
// machines have if all of it were kept, while one image uses one release.
// Every record is still read and checked; what does not apply is dropped.
func LoadFor(cacheDir string, ecos []Ecosystem, releases map[Ecosystem][]string) (*DB, error) {
	db := &DB{byPackage: map[string][]Entry{}, Content: map[Ecosystem]string{}}
	wanted := func(ecosystem string) bool {
		base, rel, ok := releaseOfEcosystem(ecosystem)
		if !ok {
			return false
		}
		set, limited := releases[Ecosystem(base)]
		return !limited || slices.Contains(set, rel)
	}
	for _, eco := range ecos {
		if !ecosystemName.MatchString(string(eco)) {
			return nil, errors.New("invalid feed ecosystem")
		}
		if fromRepos(eco) {
			entries, digest, err := readEntries(repoDataPath(cacheDir, eco))
			if os.IsNotExist(err) {
				continue // Fetch already reported this as a gap.
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", eco, err)
			}
			for _, e := range entries {
				for _, aff := range e.Affected {
					key := indexKey(aff.Package.Ecosystem, aff.Package.Name)
					db.byPackage[key] = append(db.byPackage[key], e)
				}
			}
			db.Count += len(entries)
			db.Content[eco] = digest
			db.Loaded = append(db.Loaded, eco)
			continue
		}
		// covered are the Debian releases the tracker's own data answers
		// for. Records for them are not also taken from the OSV archive.
		var covered map[string]bool
		tracked := false
		if eco == EcoDebian {
			var err error
			if covered, tracked, err = db.loadDebianTracker(cacheDir, wanted); err != nil {
				return nil, err
			}
			if set, limited := releases[eco]; tracked && limited {
				all := true
				for _, r := range set {
					all = all && covered[r]
				}
				if all {
					// Nothing is left for the archive to answer.
					db.Loaded = append(db.Loaded, eco)
					continue
				}
			}
		}
		file, err := openFeed(archivePath(cacheDir, eco))
		if err != nil {
			if os.IsNotExist(err) {
				if tracked {
					db.Loaded = append(db.Loaded, eco)
				}
				continue // Fetch already reported this as a gap.
			}
			return nil, err
		}
		var stamps [][32]byte
		err = func() error {
			defer file.Close()
			st, err := file.Stat()
			if err != nil {
				return err
			}
			zr, err := zip.NewReader(file, st.Size())
			if err != nil {
				return err
			}
			if len(zr.File) > maxRecords {
				return errors.New("too many feed entries")
			}
			remaining := uint64(maxExpandedBytes)
			ids := map[string]bool{}
			// When only some releases are wanted, a record that never
			// names one of them is not worth decoding.
			var relevant func([]byte) bool
			if set, limited := releases[eco]; limited {
				var marks [][]byte
				for _, r := range set {
					marks = append(marks, []byte(`"`+string(eco)+":"+r))
				}
				relevant = func(raw []byte) bool {
					for _, m := range marks {
						if bytes.Contains(raw, m) {
							return true
						}
					}
					return false
				}
			}
			// index files one decoded record. It runs on one goroutine, in
			// archive order.
			index := func(e Entry, digest [32]byte, decoded bool) error {
				stamps = append(stamps, digest)
				db.Count++
				if !decoded {
					return nil
				}
				if ids[e.ID] {
					return errors.New("duplicate advisory ID")
				}
				ids[e.ID] = true
				// Each package keeps the advisory with only its own part of
				// it. A kernel advisory names hundreds of packages; indexing
				// the whole of it under every one of them is what made a
				// distribution's archive too large to hold.
				byKey := map[string][]int{}
				var order []string
				for i := range e.Affected {
					aff := &e.Affected[i]
					if !wanted(aff.Package.Ecosystem) {
						continue
					}
					if _, rel, _ := strings.Cut(aff.Package.Ecosystem, ":"); covered[rel] {
						continue
					}
					if eco == EcoUbuntu {
						// Ubuntu repeats its list of built packages inside
						// every entry. Nothing here reads it.
						aff.EcosystemSpecific, aff.DatabaseSpecific = nil, nil
						// Its ranges say everything its list of every
						// version ever published does, in far less room.
						if len(aff.Ranges) > 0 {
							aff.Versions = nil
						}
					}
					key := indexKey(aff.Package.Ecosystem, aff.Package.Name)
					if _, seen := byKey[key]; !seen {
						order = append(order, key)
					}
					byKey[key] = append(byKey[key], i)
				}
				if len(order) == 0 {
					return nil
				}
				all := e.Affected
				for _, key := range order {
					part := e
					part.Affected = all[:0:0]
					for _, i := range byKey[key] {
						part.Affected = append(part.Affected, all[i])
					}
					db.byPackage[key] = append(db.byPackage[key], part)
				}
				db.noteBundle(e)
				return nil
			}
			// Records are decoded a batch at a time on several cores and
			// indexed in archive order, so the result does not depend on
			// how many cores there were. The size budget is charged before
			// a batch is read.
			var files []*zip.File
			for _, f := range zr.File {
				if strings.HasSuffix(f.Name, ".json") {
					files = append(files, f)
				}
			}
			type read struct {
				e       Entry
				digest  [32]byte
				decoded bool
				err     error
			}
			const batch = 256
			workers := min(runtime.NumCPU(), 8)
			for start := 0; start < len(files); start += batch {
				chunk := files[start:min(start+batch, len(files))]
				for _, f := range chunk {
					if f.UncompressedSize64 > remaining {
						return errors.New("invalid or oversized advisory")
					}
					remaining -= f.UncompressedSize64
				}
				out := make([]read, len(chunk))
				var wg sync.WaitGroup
				next := make(chan int)
				for w := 0; w < workers; w++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for i := range next {
							r := &out[i]
							r.e, r.digest, r.decoded, r.err = readAdvisory(chunk[i], maxAdvisoryBytes, relevant)
						}
					}()
				}
				for i := range chunk {
					next <- i
				}
				close(next)
				wg.Wait()
				for i := range out {
					if out[i].err != nil {
						return out[i].err
					}
					if err := index(out[i].e, out[i].digest, out[i].decoded); err != nil {
						return err
					}
				}
			}
			return nil
		}()
		if err != nil {
			return nil, err
		}
		// Sorted, because zip iteration order is not a property of the data.
		if len(stamps) == 0 {
			return nil, errors.New("archive contains no advisories")
		}
		slices.SortFunc(stamps, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		h := sha256.New()
		for _, st := range stamps {
			h.Write(st[:])
		}
		if tracked {
			// Both were read, so both decide whether the data moved.
			h.Write([]byte(db.Content[eco]))
		}
		db.Content[eco] = fmt.Sprintf("sha256:%x", h.Sum(nil))
		db.Loaded = append(db.Loaded, eco)
		if eco == EcoRedHat {
			if err := db.loadRepoCPE(cacheDir); err != nil {
				return nil, err
			}
		}
	}
	return db, nil
}

// noteBundle records which CVEs a distro advisory covers.
func (db *DB) noteBundle(e Entry) {
	if !isBundle(e.ID) {
		return
	}
	var cves []string
	for _, u := range append(append([]string{}, e.Upstream...), e.Aliases...) {
		if strings.HasPrefix(u, "CVE-") {
			cves = append(cves, u)
		}
	}
	if len(cves) == 0 {
		return
	}
	if db.bundles == nil {
		db.bundles = map[string][]string{}
	}
	db.bundles[e.ID] = cves
}

// isBundle reports whether an id is a distro advisory that groups CVEs.
func isBundle(id string) bool {
	for _, p := range []string{"DSA-", "DLA-", "DTSA-", "USN-"} {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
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
	if strings.EqualFold(base, "PyPI") {
		return "pypi|" + pypiName(name)
	}
	return strings.ToLower(base) + "|" + strings.ToLower(name)
}

// sameName reports whether an advisory's package name is the installed
// package's, by the rules of the ecosystem.
func sameName(ecosystem, a, b string) bool {
	if base, _, _ := strings.Cut(ecosystem, ":"); strings.EqualFold(base, "PyPI") {
		return pypiName(a) == pypiName(b)
	}
	return strings.EqualFold(a, b)
}

// Match returns the findings for an asset's packages.
func (db *DB) Match(a *asset.Asset) []finding.Finding {
	var out []finding.Finding
	release := releaseOf(a)
	scopes := db.rpmScopesFor(a)

	for _, p := range a.Packages {
		if p.Type == "rpm" {
			out = append(out, db.matchRPM(p, a, scopes)...)
			continue
		}
		if upstreamSkipped(p) {
			continue
		}
		eco := osvEcosystem(p, a)
		if eco == "" {
			continue
		}
		// Distro advisories are written against the source package, not the
		// binary package installed from it: Debian's glibc advisory covers
		// libc6 and libc-bin, its openssl advisory covers libssl3. Looking
		// them up by binary name finds only the packages whose names happen
		// to match their source, and silently misses the rest. The range is
		// compared with the source version for the same reason (a binNMU
		// rebuild adds +b1 to the binary version only). The finding is still
		// reported against the installed package, because that is what is in
		// the image.
		name, cmp := p.Name, p
		if distroType(p.Type) && p.SourceName != "" {
			name = p.SourceName
			if p.SourceVersion != "" {
				cmp.Version = p.SourceVersion
			}
		}
		for _, e := range db.byPackage[indexKey(eco, name)] {
			if f, ok := evaluate(e, p, cmp, name, a, eco, release); ok {
				out = append(out, f)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return dropBundles(dedupe(out), db)
}

// dropBundles removes distro advisories (Debian DSA and DLA records) whose
// every CVE is already reported against the same package.
//
// Debian publishes each flaw twice: once per CVE, and again inside the
// security advisory that shipped the fix for several of them. Reporting both
// counts one flaw two or three times. The per-CVE record is kept, because it
// is what KEV, EPSS and the CVE record speak about; the bundle is kept only
// when it covers something no per-CVE record did.
func dropBundles(in []finding.Finding, db *DB) []finding.Finding {
	have := map[string]bool{}
	for _, f := range in {
		if strings.HasPrefix(f.RuleID, "CVE-") && f.Package != nil {
			have[f.Package.PackageID+"|"+f.RuleID] = true
		}
	}
	out := in[:0]
	for _, f := range in {
		if f.Package != nil && db.bundles[f.ID] != nil {
			covered := true
			for _, c := range db.bundles[f.ID] {
				if strings.HasPrefix(c, "CVE-") && !have[f.Package.PackageID+"|"+c] {
					covered = false
				}
			}
			if covered {
				continue
			}
		}
		out = append(out, f)
	}
	return out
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
	case "golang":
		return "Go"
	}
	return ""
}

// upstreamSkipped reports a language package or program that the
// distribution installed: its fixes arrive as distribution updates to the
// OS package that owns it, and those are what it is matched by.
func upstreamSkipped(p asset.Package) bool {
	return p.ManagedBy != "" && !distroType(p.Type)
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

// Missing returns the ecosystems that were asked for and are not in the
// index because their archive was not there to read. Packages of those
// kinds were matched against nothing, which is not the same as clean.
func (db *DB) Missing(ecos []Ecosystem) []Ecosystem {
	var out []Ecosystem
	for _, e := range ecos {
		if e == "" || fromRepos(e) || slices.Contains(db.Loaded, e) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// releaseOfEcosystem splits an advisory's ecosystem into the distribution
// and the release it is written for: "Debian:12" is Debian, 12.
//
// Ubuntu writes "Ubuntu:22.04:LTS" for what its ordinary repositories carry,
// and "Ubuntu:Pro:22.04:LTS" for fixes that reach only machines with an
// Ubuntu Pro subscription. An image built from the ordinary repositories
// cannot install those, so they are not counted as fixes it is missing:
// ok is false for them.
func releaseOfEcosystem(ecosystem string) (base, release string, ok bool) {
	base, release, _ = strings.Cut(ecosystem, ":")
	if !strings.EqualFold(base, "Ubuntu") {
		return base, release, true
	}
	if strings.HasPrefix(release, "Pro:") {
		return base, "", false
	}
	return base, strings.TrimSuffix(release, ":LTS"), true
}

// distroType reports whether advisories for this package type are keyed by
// source package.
func distroType(t string) bool { return t == "deb" || t == "apk" || t == "rpm" }

// evaluate checks one advisory against one package. p is the installed
// package; cmp carries the version to compare, and name the name the
// advisory is filed under, which for distro packages is the source's.
func evaluate(e Entry, p, cmp asset.Package, name string, a *asset.Asset, eco, release string) (finding.Finding, bool) {
	for _, aff := range e.Affected {
		if !sameName(aff.Package.Ecosystem, aff.Package.Name, name) {
			continue
		}
		base, rel, ok := releaseOfEcosystem(aff.Package.Ecosystem)
		if !ok || !strings.EqualFold(base, eco) {
			continue
		}
		// An advisory for another release of the same distro does not apply
		// here, and treating it as if it did is a false positive with a very
		// confident tone.
		if rel != "" && release != "" && !strings.EqualFold(rel, release) {
			continue
		}

		affected, fixedIn := inRange(aff.Ranges, aff.Versions, cmp)
		if !affected {
			continue
		}
		f := build(e, p, a, fixedIn)
		applyUrgency(&f, aff.EcosystemSpecific)
		f.Symbols = symbols(aff.EcosystemSpecific)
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
	listed := false
	for _, v := range versions {
		if v == p.Version {
			listed = true
			break
		}
	}

	fixedAbove := "" // the lowest fixed version above the installed one, from any range
	for _, r := range ranges {
		if strings.EqualFold(r.Type, "GIT") {
			continue // commit ranges say nothing about a packaged version
		}
		var open bool
		for _, ev := range r.Events {
			switch {
			case ev.Introduced != "":
				if ev.Introduced == "0" || Compare(p.Type, p.Version, ev.Introduced) >= 0 {
					open = true
				}
			case ev.Fixed != "":
				if Compare(p.Type, p.Version, ev.Fixed) < 0 &&
					(fixedAbove == "" || Compare(p.Type, ev.Fixed, fixedAbove) < 0) {
					fixedAbove = ev.Fixed
				}
				if open && Compare(p.Type, p.Version, ev.Fixed) < 0 {
					return true, ev.Fixed
				}
				if open && Compare(p.Type, p.Version, ev.Fixed) >= 0 {
					open = false
				}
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
	}

	// An explicit version list is authoritative for "affected", but it says
	// nothing about the fix — that is in the ranges of the same record. Reading
	// only the list reported every listed version as having no fix, which on
	// Debian is most of them, so a fixed CVE read as "wait for upstream".
	if listed {
		return true, fixedAbove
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
	if e.feed != "" {
		f.Feed = e.feed
	}
	if fixedIn != "" {
		f.FixState = finding.FixStateFixed
	} else {
		f.FixState = finding.FixStateNotFixed
	}
	f.Severity, f.Threat.CVSSBase, f.Threat.CVSSVector = severity(e)
	f.Threat.CVSSv4Vector = vectorV4(e)
	f.Weaknesses = weaknesses(e.DatabaseSpecific)
	f.Threat.ExploitRefs = exploitRefs(e)
	if IsMalicious(e.ID) {
		// A malicious-package record is not a flaw in good software: the
		// package itself is the attack. There is no version to upgrade to and
		// no exploitability question to ask, so it is reported as a supply
		// chain finding at the top of the scale.
		f.Category = finding.CategorySupplyChain
		f.RuleID = e.ID
		f.Severity = finding.SeverityCritical
		f.FixState = finding.FixStateWontFix
		f.FixedVersion = ""
		f.Description = "This package version is recorded as malicious: it was published to attack whoever installs it. " +
			"Remove it and treat anything that ran it as compromised."
	}
	return f
}

// IsMalicious reports whether an OSV id is a malicious-package record. The
// OpenSSF malicious-packages project publishes these into the npm and PyPI
// archives under the MAL- prefix.
func IsMalicious(id string) bool { return strings.HasPrefix(id, "MAL-") }

// vectorV4 returns the CVSS v4 vector when the record carries one.
func vectorV4(e Entry) string {
	for _, s := range e.Severity {
		if strings.EqualFold(s.Type, "CVSS_V4") {
			return s.Score
		}
	}
	return ""
}

// weaknesses reads the CWE identifiers GitHub's advisory database attaches to
// its records (database_specific.cwe_ids).
func weaknesses(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var spec struct {
		CWEIDs []string `json:"cwe_ids"`
	}
	if json.Unmarshal(raw, &spec) != nil {
		return nil
	}
	var out []string
	for _, c := range spec.CWEIDs {
		if c = strings.ToUpper(strings.TrimSpace(c)); strings.HasPrefix(c, "CWE-") {
			out = append(out, c)
		}
	}
	return out
}

// exploitHosts are sites whose pages exist to publish working exploits.
// A link there is a proof of concept by construction.
var exploitHosts = []string{"exploit-db.com", "www.exploit-db.com", "packetstormsecurity.com", "packetstorm.news"}

// exploitRefs keeps the references that are exploits by their publisher's
// own label (OSV type EVIDENCE) or by where they live. Anything vaguer, such
// as a blog post that mentions a proof of concept, is not counted: "public
// exploit exists" is a claim that moves a deadline, so it needs a source.
func exploitRefs(e Entry) []string {
	var out []string
	for _, r := range e.References {
		if strings.EqualFold(r.Type, "EVIDENCE") || IsExploitHost(r.URL) {
			out = append(out, r.URL)
		}
	}
	return out
}

// IsExploitHost reports whether a URL is on a site that publishes exploits.
func IsExploitHost(raw string) bool {
	host := raw
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	host = strings.ToLower(host)
	for _, h := range exploitHosts {
		if host == h {
			return true
		}
	}
	return false
}

// symbols reads the vulnerable functions a Go advisory names, as fully
// qualified names: "golang.org/x/net/html.Parse",
// "golang.org/x/net/html.(*Tokenizer).Next" for a method. The pointer form is
// used for methods because that is how the Go linker names them in a binary's
// function table, and either receiver form can appear there.
func symbols(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var spec struct {
		Imports []struct {
			Path    string   `json:"path"`
			Symbols []string `json:"symbols"`
		} `json:"imports"`
	}
	if json.Unmarshal(raw, &spec) != nil {
		return nil
	}
	var out []string
	for _, imp := range spec.Imports {
		for _, sym := range imp.Symbols {
			out = append(out, QualifySymbol(imp.Path, sym))
		}
	}
	return out
}

// QualifySymbol turns an OSV (path, symbol) pair into the name the linker
// gives it: a function stays path.F, a method T.M becomes path.(*T).M. The
// value-receiver form path.T.M is matched separately by the caller.
func QualifySymbol(path, sym string) string {
	if t, m, ok := strings.Cut(sym, "."); ok {
		return path + ".(*" + t + ")." + m
	}
	return path + "." + sym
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
