package match

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

// No test asks the real tracker. One that wants a tracker serves its own.
func init() { debianTrackerURL = "http://127.0.0.1:1/no-tracker-in-tests" }

// tracker is a small copy of the tracker's file, with one entry for each
// thing it can say.
const tracker = `{
 "openssl": {
  "CVE-2026-0001": {"description": "fixed in a later version", "releases": {
    "bookworm": {"status": "resolved", "fixed_version": "3.0.9-1", "urgency": "not yet assigned"},
    "trixie":   {"status": "resolved", "fixed_version": "3.5.0-1", "urgency": "not yet assigned"},
    "sid":      {"status": "resolved", "fixed_version": "3.6.0-1", "urgency": "not yet assigned"}}},
  "CVE-2026-0002": {"releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}},
  "CVE-2026-0003": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}}},
  "CVE-2026-0004": {"releases": {"bookworm": {"status": "undetermined", "urgency": "not yet assigned"}}},
  "CVE-2026-0005": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "3.0.9-1; rm -rf /", "urgency": "low"}}},
  "TEMP-0000001-ABCDEF": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}}
 },
 "Bad Name": {"CVE-2026-0006": {"releases": {"bookworm": {"status": "open"}}}},
 "zlib": {"CVE-2026-0001": {"releases": {"bookworm": {"status": "open", "urgency": "low"}}}}
}`

func serveTracker(t *testing.T, body *string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(*body)) }))
	prev := debianTrackerURL
	debianTrackerURL = srv.URL
	t.Cleanup(func() { debianTrackerURL = prev; srv.Close() })
}

func debian(release, pkg, version string) *asset.Asset {
	a := debianAsset(pkg, version)
	a.Platform.DistroVersion = release
	return a
}

func ids(fs []finding.Finding) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, f := range fs {
		out[f.RuleID] = f
	}
	return out
}

// The tracker's answer is the answer: what it calls fixed is compared, what
// it calls open has no fix, and what it says does not affect a release, or
// does not know, is not reported.
func TestDebianIsMatchedAgainstItsOwnTracker(t *testing.T) {
	dir := t.TempDir()
	body := tracker
	serveTracker(t, &body)
	st := fetchDebianTracker(context.Background(), dir, 0, feed.State{})
	if st.LastError != "" || st.SourceID != "debian-tracker" || st.Snapshot == "" || st.LastChange.IsZero() {
		t.Fatalf("state = %+v", st)
	}
	releases := map[Ecosystem][]string{EcoDebian: {"12"}}
	db, err := LoadFor(dir, []Ecosystem{EcoDebian}, releases)
	if err != nil {
		t.Fatal(err)
	}
	// There is no archive at all, and Debian is still answered for.
	if len(db.Missing([]Ecosystem{EcoDebian})) != 0 {
		t.Error("Debian is reported as having no data")
	}
	got := ids(db.Match(debian("12", "openssl", "3.0.8-1")))
	if len(got) != 2 {
		t.Fatalf("findings = %v", got)
	}
	if f := got["CVE-2026-0001"]; f.FixedVersion != "3.0.9-1" || f.Feed != "debian-tracker" || f.FixState != finding.FixStateFixed {
		t.Errorf("fixed one = %+v", f)
	}
	if f := got["CVE-2026-0002"]; f.FixedVersion != "" || !strings.Contains(f.Description, "marked it unimportant") {
		t.Errorf("open, unimportant one = %+v", f)
	}
	// At the fixed version, the fixed one is gone.
	if got := ids(db.Match(debian("12", "openssl", "3.0.9-1"))); len(got) != 1 || got["CVE-2026-0002"].RuleID == "" {
		t.Errorf("at the fixed version: %v", got)
	}
	// Another package's entry for the same CVE is its own.
	if got := ids(db.Match(debian("12", "zlib", "1.2-1"))); len(got) != 1 || got["CVE-2026-0001"].FixedVersion != "" {
		t.Errorf("zlib: %v", got)
	}
	// Each release has its own fix.
	db13, err := LoadFor(dir, []Ecosystem{EcoDebian}, map[Ecosystem][]string{EcoDebian: {"13"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(db13.Match(debian("13", "openssl", "3.4.0-1"))); len(got) != 1 || got["CVE-2026-0001"].FixedVersion != "3.5.0-1" {
		t.Errorf("trixie: %v", got)
	}
}

// The same tracker file gives the same records, byte for byte, so that
// "the data changed" means it did.
func TestTheSameTrackerGivesTheSameSnapshot(t *testing.T) {
	body := tracker
	serveTracker(t, &body)
	one := fetchDebianTracker(context.Background(), t.TempDir(), 0, feed.State{})
	dir := t.TempDir()
	two := fetchDebianTracker(context.Background(), dir, 0, feed.State{})
	if one.Snapshot == "" || one.Snapshot != two.Snapshot {
		t.Fatalf("snapshots differ: %s %s", one.Snapshot, two.Snapshot)
	}
	again := fetchDebianTracker(context.Background(), dir, 0, two)
	if !again.LastChange.Equal(two.LastChange) {
		t.Error("an identical download counted as a change")
	}
}

// A release the tracker has stopped answering for, or has not been taught
// yet, is matched against the archive as before. It is never read as clean
// because the tracker is silent.
func TestAReleaseTheTrackerDoesNotCoverStillUsesTheArchive(t *testing.T) {
	dir := t.TempDir()
	body := tracker
	serveTracker(t, &body)
	if st := fetchDebianTracker(context.Background(), dir, 0, feed.State{}); st.LastError != "" {
		t.Fatal(st.LastError)
	}
	old := `{"id":"DEBIAN-CVE-2020-0001","upstream":["CVE-2020-0001"],"modified":"2024-01-01T00:00:00Z","affected":[
	  {"package":{"ecosystem":"Debian:11","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
	  {"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	if err := os.WriteFile(archivePath(dir, EcoDebian), []byte(zipOf(t, map[string]string{"DEBIAN-CVE-2020-0001.json": old}, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := LoadFor(dir, []Ecosystem{EcoDebian}, map[Ecosystem][]string{EcoDebian: {"11"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(db.Match(debian("11", "openssl", "1.1.1-1"))); len(got) != 1 || got["CVE-2020-0001"].Feed != "osv" {
		t.Errorf("Debian 11: %v", got)
	}
	// With every release loaded, the tracker answers for 12 and the
	// archive's stale entry for 12 is not added to it.
	all, err := Load(dir, []Ecosystem{EcoDebian})
	if err != nil {
		t.Fatal(err)
	}
	got := ids(all.Match(debian("12", "openssl", "3.0.8-1")))
	if _, stale := got["CVE-2020-0001"]; stale || len(got) != 2 {
		t.Errorf("Debian 12 with both loaded: %v", got)
	}
	if got := ids(all.Match(debian("11", "openssl", "1.1.1-1"))); len(got) != 1 {
		t.Errorf("Debian 11 with both loaded: %v", got)
	}
}

// When the tracker cannot be reached, the copy already held is kept and
// the failure is reported. With no copy, Debian falls back to the archive.
func TestATrackerThatCannotBeReachedIsReportedAndNotFatal(t *testing.T) {
	dir := t.TempDir()
	body := tracker
	serveTracker(t, &body)
	good := fetchDebianTracker(context.Background(), dir, 0, feed.State{})
	body = "<html>down for maintenance</html>"
	bad := fetchDebianTracker(context.Background(), dir, 0, good)
	if bad.LastError == "" || bad.ConsecutiveFailures != 1 || bad.Snapshot != good.Snapshot || !bad.LastSuccess.Equal(good.LastSuccess) {
		t.Errorf("state after a failed refresh = %+v", bad)
	}
	db, err := LoadFor(dir, []Ecosystem{EcoDebian}, map[Ecosystem][]string{EcoDebian: {"12"}})
	if err != nil || len(db.Match(debian("12", "openssl", "3.0.8-1"))) != 2 {
		t.Errorf("the copy already held was not used: %v", err)
	}
	// A tracker file someone has damaged stops the scan. It is not skipped.
	if err := os.WriteFile(trackerPath(dir), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	_ = os.Chtimes(trackerPath(dir), past, past)
	if _, err := LoadFor(dir, []Ecosystem{EcoDebian}, nil); err == nil {
		t.Error("a damaged tracker file was accepted")
	}
	// With no tracker file, nothing changes from before.
	empty := t.TempDir()
	db, err = LoadFor(empty, []Ecosystem{EcoDebian}, nil)
	if err != nil || len(db.Missing([]Ecosystem{EcoDebian})) != 1 {
		t.Errorf("with nothing downloaded, Debian should be reported as missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(empty, "Debian.tracker.json.gz")); err == nil {
		t.Error("loading wrote a tracker file")
	}
}

// Whatever the tracker's address serves, reading it ends in records or in
// an error, and every record it gives is one the loader accepts.
func FuzzDebianTracker(f *testing.F) {
	f.Add(tracker)
	f.Add(`{"a":{"CVE-2026-1":{"releases":{"bookworm":{"status":"open"}}}}}`)
	f.Add(`{"a":[]}`)
	f.Add(`{`)
	f.Fuzz(func(t *testing.T, body string) {
		path := filepath.Join(t.TempDir(), "tracker.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Skip()
		}
		past := time.Now().Add(-time.Minute)
		_ = os.Chtimes(path, past, past)
		records, err := readDebianTracker(path)
		if err != nil {
			return
		}
		for _, r := range records {
			if !strings.HasPrefix(r.ID, "DEBIAN-CVE-") || len(r.Affected) == 0 {
				t.Fatalf("record %+v", r)
			}
			for _, a := range r.Affected {
				if !debName.MatchString(a.Package.Name) || !strings.HasPrefix(a.Package.Ecosystem, "Debian:") {
					t.Fatalf("affected %+v", a)
				}
			}
		}
	})
}
