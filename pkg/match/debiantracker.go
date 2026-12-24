package match

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/feed"
)

// DebianTrackerURL is the Debian security team's own record of which
// source package is affected by which CVE in which release.
//
// OSV republishes this data, and Krino used to read that copy. Measured
// against the tracker on the same day, the copy still listed CVEs the
// tracker had since marked as not affecting a package, and did not yet
// have the newest ones. Reading the tracker itself removes the middle step.
const DebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"

// debianTrackerURL is a variable so tests can serve the tracker locally.
var debianTrackerURL = DebianTrackerURL

// debianReleases maps the tracker's release names to the version numbers
// an image reports. A release that is not here, or that the tracker has
// stopped answering for, is matched against the OSV archive as before, so
// a release this list has not caught up with is never read as clean.
var debianReleases = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

const debianTrackerFeed = "debian-tracker"

var (
	debName    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	debVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~-]{1,128}$`)
	cveID      = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
)

// The tracker's records are kept in the same form as an OSV archive, one
// record to a file in a zip, so that a scan reads only the records for the
// packages it meets, as it does for any other archive.
func trackerPath(dir string) string      { return filepath.Join(dir, "Debian-tracker.zip") }
func trackerIndexPath(dir string) string { return filepath.Join(dir, "Debian-tracker.index.json.gz") }

// trackerReleases is the name, inside the kept tracker, of the list of
// releases it answers for.
const trackerReleases = "RELEASES"

// fetchDebianTracker refreshes the tracker and stores what it says as
// advisory records, one per CVE.
func fetchDebianTracker(ctx context.Context, dir string, maxAge time.Duration, before feed.State) feed.State {
	path := trackerPath(dir)
	st := feed.State{SourceID: debianTrackerFeed, Scope: string(EcoDebian), LastAttempt: time.Now().UTC()}
	fail := func(err error) feed.State {
		st.ConsecutiveFailures = before.ConsecutiveFailures + 1
		st.LastError = err.Error()
		st.LastSuccess, st.Snapshot, st.LastChange = before.LastSuccess, before.Snapshot, before.LastChange
		return st
	}
	done := func() feed.State {
		digest, err := digestOf(path)
		if err != nil {
			return fail(err)
		}
		st.Snapshot, st.LastChange = digest, before.LastChange
		if digest != before.Snapshot {
			st.LastChange = st.LastSuccess
		}
		return st
	}
	if fi, ok := cachedArchive(path, maxAge); ok {
		st.LastSuccess, st.LastAttempt = fi.ModTime().UTC(), fi.ModTime().UTC()
		return done()
	}
	raw, err := os.CreateTemp(dir, ".tracker-*")
	if err != nil {
		return fail(err)
	}
	defer os.Remove(raw.Name())
	if err := raw.Close(); err != nil {
		return fail(err)
	}
	if err := download(ctx, debianTrackerURL, raw.Name()); err != nil {
		return fail(err)
	}
	entries, err := readDebianTracker(raw.Name())
	if err != nil {
		return fail(err)
	}
	if err := writeTracker(path, entries); err != nil {
		return fail(err)
	}
	// The form an earlier Krino kept it in is no longer read.
	_ = os.Remove(filepath.Join(dir, "Debian.tracker.json.gz"))
	st.LastSuccess = st.LastAttempt
	return done()
}

// writeTracker keeps the tracker's records. The same records always give
// the same bytes, so that "the data changed" means it did.
func writeTracker(path string, entries []repoRecord) error {
	if len(entries) == 0 || len(entries) > maxRecords {
		return errors.New("empty or oversized tracker")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tracker-zip-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := zip.NewWriter(tmp)
	releases := map[string]bool{}
	for _, e := range entries {
		for _, a := range e.Affected {
			if _, rel, ok := strings.Cut(a.Package.Ecosystem, ":"); ok {
				releases[rel] = true
			}
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.ID + ".json", Method: zip.Deflate})
		if err != nil {
			return errors.Join(err, tmp.Close())
		}
		if err := json.NewEncoder(w).Encode(e); err != nil {
			return errors.Join(err, tmp.Close())
		}
	}
	list := make([]string, 0, len(releases))
	for r := range releases {
		list = append(list, r)
	}
	sort.Strings(list)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: trackerReleases, Method: zip.Deflate})
	if err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := json.NewEncoder(w).Encode(list); err != nil {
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

// readDebianTracker turns the tracker's file into advisory records. The
// file is one large object keyed by source package, so it is read a
// package at a time.
func readDebianTracker(path string) ([]repoRecord, error) {
	f, err := openFeed(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("the Debian tracker's file is not in the form expected")
	}
	type release struct {
		Status  string `json:"status"`
		Fixed   string `json:"fixed_version"`
		Urgency string `json:"urgency"`
	}
	type record struct {
		Releases map[string]release `json:"releases"`
	}
	byCVE := map[string]*repoRecord{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		pkg, _ := tok.(string)
		var cves map[string]record
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("the Debian tracker's entry for %q: %w", pkg, err)
		}
		if !debName.MatchString(pkg) {
			continue
		}
		for id, rec := range cves {
			// Entries without a CVE number are the tracker's own
			// placeholders. They were never reported and are not now.
			if !cveID.MatchString(id) {
				continue
			}
			for name, rel := range rec.Releases {
				number, known := debianReleases[name]
				if !known {
					continue
				}
				var events []map[string]any
				switch {
				case rel.Status == "open":
					events = []map[string]any{{"introduced": "0"}}
				case rel.Status == "resolved" && rel.Fixed != "" && rel.Fixed != "0" && debVersion.MatchString(rel.Fixed):
					events = []map[string]any{{"introduced": "0"}, {"fixed": rel.Fixed}}
				default:
					// Fixed version 0 is the tracker saying the release
					// was never affected. Undetermined is it saying it
					// does not know, which is not a finding.
					continue
				}
				r := byCVE[id]
				if r == nil {
					if len(byCVE) >= maxRecords {
						return nil, errors.New("the Debian tracker lists more CVEs than Krino will hold")
					}
					// No summary is taken from the tracker: it repeats
					// the CVE's description, which is read from the
					// CVE's own record.
					r = &repoRecord{ID: "DEBIAN-" + id, Upstream: []string{id}}
					byCVE[id] = r
				}
				var af repoAffected
				af.Package.Ecosystem, af.Package.Name = string(EcoDebian)+":"+number, pkg
				af.Ranges = []repoRange{{Type: "ECOSYSTEM", Events: events}}
				if rel.Urgency != "" {
					af.EcosystemSpecific = map[string]string{"urgency": rel.Urgency}
				}
				r.Affected = append(r.Affected, af)
			}
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("the Debian tracker's file ends early")
	}
	out := make([]repoRecord, 0, len(byCVE))
	for _, r := range byCVE {
		// Map order is not a property of the data: the same tracker
		// file must always give the same records.
		sort.Slice(r.Affected, func(i, j int) bool {
			a, b := r.Affected[i].Package, r.Affected[j].Package
			if a.Ecosystem != b.Ecosystem {
				return a.Ecosystem < b.Ecosystem
			}
			return a.Name < b.Name
		})
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// loadDebianTracker makes the kept tracker ready to be read from, and
// returns the releases it answers for. ok is false when there is no
// tracker file, which leaves Debian to the OSV archive.
func (db *DB) loadDebianTracker(dir string, wanted func(string) bool) (covered map[string]bool, ok bool, err error) {
	path := trackerPath(dir)
	list, err := trackerCovers(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("Debian tracker: %w", err)
	}
	content, err := db.attachFile(path, trackerIndexPath(dir), EcoDebian, debianTrackerFeed, wanted, nil)
	if err != nil {
		return nil, false, fmt.Errorf("Debian tracker: %w", err)
	}
	db.Content[EcoDebian] = content
	covered = map[string]bool{}
	for _, r := range list {
		covered[r] = true
	}
	return covered, true, nil
}

// trackerCovers reads the list of releases out of the kept tracker.
func trackerCovers(path string) ([]string, error) {
	f, err := openFeed(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil, err
	}
	for _, e := range zr.File {
		if e.Name != trackerReleases || e.UncompressedSize64 > 1<<16 {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return nil, err
		}
		var list []string
		err = json.NewDecoder(io.LimitReader(r, 1<<16)).Decode(&list)
		if err = errors.Join(err, r.Close()); err != nil {
			return nil, err
		}
		return list, nil
	}
	return nil, errors.New("the kept tracker does not say which releases it covers")
}
