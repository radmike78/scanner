package match

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/oracleoval"
	"github.com/radmike78/scanner/pkg/updateinfo"
)

// Amazon Linux, Oracle Linux and Fedora publish no OSV data. Amazon's
// advisories come from its package repositories (updateinfo, what "dnf
// updateinfo" reads), Oracle's from its OVAL feed and Fedora's from its
// update system, Bodhi; one data set per release, converted to the same
// advisory records the rest of the matcher uses so they are scoped,
// compared and reported exactly like Red Hat's or Rocky's.

// Advisory bases for these distributions; an ecosystem is base:release.
const (
	baseAmazon = "Amazon Linux"
	baseOracle = "Oracle Linux"
	baseFedora = "Fedora"
)

// repoEcosystem names the repository-sourced data for a release, e.g.
// "Amazon Linux:2023", or "" when the distribution is not one of them.
func repoEcosystem(distro, version string) Ecosystem {
	major, _, _ := strings.Cut(version, ".")
	switch {
	case distro == "amzn" && (major == "2" || major == "2023"):
		return Ecosystem(baseAmazon + ":" + major)
	case distro == "ol" && major != "":
		return Ecosystem(baseOracle + ":" + major)
	case distro == "fedora" && major != "":
		return Ecosystem(baseFedora + ":" + major)
	}
	return ""
}

// fromRepos reports whether an ecosystem is repository-sourced.
func fromRepos(eco Ecosystem) bool {
	base, rel, ok := strings.Cut(string(eco), ":")
	return ok && rel != "" && (base == baseAmazon || base == baseOracle || base == baseFedora)
}

func repoDataPath(dir string, eco Ecosystem) string {
	return filepath.Join(dir, strings.NewReplacer(" ", "-", ":", "-").Replace(string(eco))+".updateinfo.json.gz")
}

// repoSource maps an ecosystem back to the distribution and release.
func repoSource(eco Ecosystem) (distro, version string) {
	base, rel, _ := strings.Cut(string(eco), ":")
	switch base {
	case baseAmazon:
		return "amzn", rel
	case baseOracle:
		return "ol", rel
	}
	return "fedora", rel
}

// repoArch is the repository architecture to read. Every architecture's
// repository carries the same advisories and versions, so x86_64 serves.
const repoArch = "x86_64"

// fetchRepoAdvisories refreshes one release's advisories from its
// repositories and stores them as advisory records.
func fetchRepoAdvisories(ctx context.Context, dir string, eco Ecosystem, maxAge time.Duration, before feed.State) feed.State {
	path := repoDataPath(dir, eco)
	source := "updateinfo"
	switch d, _ := repoSource(eco); d {
	case "ol":
		source = "oracle-oval"
	case "fedora":
		source = "fedora-bodhi"
	}
	st := feed.State{SourceID: source, Scope: string(eco)}
	st.LastAttempt = time.Now().UTC()
	fail := func(err error) feed.State {
		st.ConsecutiveFailures = before.ConsecutiveFailures + 1
		st.LastError = err.Error()
		st.LastSuccess, st.Snapshot, st.LastChange = before.LastSuccess, before.Snapshot, before.LastChange
		return st
	}
	if fi, ok := cachedArchive(path, maxAge); ok {
		digest, err := digestOf(path)
		if err != nil {
			return fail(err)
		}
		st.LastSuccess, st.LastAttempt = fi.ModTime().UTC(), fi.ModTime().UTC()
		st.Snapshot, st.LastChange = digest, before.LastChange
		if digest != before.Snapshot {
			st.LastChange = st.LastSuccess
		}
		return st
	}
	distro, version := repoSource(eco)
	var entries []repoRecord
	if distro == "ol" {
		// Oracle's OVAL feed, not its yum repositories: once a release
		// leaves public support (Oracle Linux 7 in December 2024) its fixes
		// are published only to Extended Support, and the public repository
		// stops changing, so an image built from it reads as fully patched.
		advs, err := oracleoval.Fetch(ctx, nil, oracleOVALURL)
		if err != nil {
			return fail(err)
		}
		entries = entriesFromOVAL(advs, version, string(eco))
	} else if distro == "fedora" {
		advs, err := updateinfo.FetchBodhi(ctx, nil, bodhiURL, version)
		if err != nil {
			return fail(err)
		}
		entries = entriesFrom(advs, string(eco))
	} else {
		repos := updateinfo.Repos(distro, version, repoArch)
		if len(repos) == 0 {
			return fail(fmt.Errorf("no repositories known for %s", eco))
		}
		for _, r := range repos {
			advs, err := updateinfo.Fetch(ctx, nil, r)
			if err != nil {
				return fail(err)
			}
			entries = append(entries, entriesFrom(advs, string(eco))...)
		}
	}
	if err := writeEntries(path, entries); err != nil {
		return fail(err)
	}
	st.LastSuccess = st.LastAttempt
	digest, err := digestOf(path)
	if err != nil {
		return fail(err)
	}
	st.Snapshot = digest
	st.LastChange = before.LastChange
	if st.Snapshot != before.Snapshot {
		st.LastChange = st.LastSuccess
	}
	return st
}

// repoRecord is an update notice in OSV's shape, as stored and then read
// back as an Entry.
type repoRecord struct {
	ID       string         `json:"id"`
	Upstream []string       `json:"upstream"`
	Summary  string         `json:"summary,omitempty"`
	Modified string         `json:"modified,omitempty"`
	Affected []repoAffected `json:"affected"`
}

type repoAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []repoRange `json:"ranges"`
	// EcosystemSpecific carries what the distribution says about this
	// package in particular, such as Debian's urgency.
	EcosystemSpecific map[string]string `json:"ecosystem_specific,omitempty"`
}

type repoRange struct {
	Type   string           `json:"type"`
	Events []map[string]any `json:"events"`
}

// oracleOVALURL and bodhiURL are variables so tests can serve them locally.
var (
	oracleOVALURL = oracleoval.URL
	bodhiURL      = updateinfo.BodhiURL
)

// entriesFromOVAL converts one release's ELSAs to advisory records.
func entriesFromOVAL(advs []oracleoval.Advisory, release, eco string) []repoRecord {
	var out []repoRecord
	for _, a := range advs {
		if a.Release != release {
			continue
		}
		r := repoRecord{ID: a.ID, Upstream: a.CVEs, Summary: a.Title, Modified: a.Issued}
		names := make([]string, 0, len(a.Fixed))
		for n := range a.Fixed {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			var af repoAffected
			af.Package.Ecosystem, af.Package.Name = eco, n
			af.Ranges = []repoRange{{Type: "ECOSYSTEM", Events: []map[string]any{{"introduced": "0"}, {"fixed": a.Fixed[n]}}}}
			r.Affected = append(r.Affected, af)
		}
		out = append(out, r)
	}
	return out
}

// entriesFrom converts update notices to advisory records. A security
// notice that names no CVE is kept and reported under its own id; other
// notices without a CVE are not vulnerabilities.
func entriesFrom(advs []updateinfo.Advisory, eco string) []repoRecord {
	var out []repoRecord
	for _, a := range advs {
		if len(a.Packages) == 0 || (len(a.CVEs) == 0 && a.Type != "security") {
			continue
		}
		r := repoRecord{ID: a.ID, Upstream: a.CVEs, Summary: a.Title, Modified: a.Issued}
		for _, p := range a.Packages {
			var af repoAffected
			af.Package.Ecosystem, af.Package.Name = eco, p.Name
			af.Ranges = []repoRange{{Type: "ECOSYSTEM", Events: []map[string]any{{"introduced": "0"}, {"fixed": p.EVR()}}}}
			r.Affected = append(r.Affected, af)
		}
		out = append(out, r)
	}
	return out
}

func writeEntries(path string, entries []repoRecord) error {
	if len(entries) == 0 || len(entries) > maxRecords {
		return errors.New("empty or oversized repository update")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".updateinfo-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	if err := json.NewEncoder(zw).Encode(entries); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := zw.Close(); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readEntries(path string) ([]Entry, string, error) {
	f, err := openFeed(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	digest := sha256.New()
	compressed := &io.LimitedReader{R: f, N: maxArchiveBytes + 1}
	zr, err := gzip.NewReader(io.TeeReader(compressed, digest))
	if err != nil {
		return nil, "", err
	}
	defer zr.Close()
	limited := &io.LimitedReader{R: zr, N: maxExpandedBytes + 1}
	dec := json.NewDecoder(limited)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, "", errors.New("invalid repository feed")
	}
	var out []Entry
	for dec.More() {
		var entry Entry
		if len(out) >= maxRecords || dec.Decode(&entry) != nil || entry.ID == "" {
			return nil, "", errors.New("invalid repository record")
		}
		out = append(out, entry)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') || dec.Decode(new(any)) != io.EOF || limited.N <= 0 || compressed.N <= 0 || len(out) == 0 {
		return nil, "", errors.New("incomplete or empty repository feed")
	}
	return out, fmt.Sprintf("sha256:%x", digest.Sum(nil)), nil
}
