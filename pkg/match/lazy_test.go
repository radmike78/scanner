package match

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func pypi(id, pkg, fixed string) string {
	return fmt.Sprintf(`{"id":%q,"modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, id, pkg, fixed)
}

// writeArchive puts an archive where the loader looks, dated a little in
// the past, as a downloaded one is.
func writeArchive(t *testing.T, dir string, eco Ecosystem, records map[string]string) {
	t.Helper()
	path := archivePath(dir, eco)
	if err := os.WriteFile(path, []byte(zipOf(t, records, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
}

func records(n int) map[string]string {
	out := map[string]string{
		"GHSA-aaaa.json": pypi("GHSA-aaaa", "urllib3", "1.26.19"),
		"GHSA-bbbb.json": pypi("GHSA-bbbb", "URLLIB3", "2.0.7"),
		"GHSA-cccc.json": pypi("GHSA-cccc", "requests", "2.32.0"),
	}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("GHSA-x%04d", i)
		out[id+".json"] = pypi(id, fmt.Sprintf("lib%d", i), "9")
	}
	return out
}

func found(t *testing.T, db *DB, name, version string) []string {
	t.Helper()
	a := debianAsset(name, version)
	a.Platform.Distro, a.Platform.DistroVersion = "", ""
	a.Packages[0].Type, a.Packages[0].SourceName, a.Packages[0].ID = "python", "", "python:"+name
	var ids []string
	for _, f := range db.Match(a) {
		ids = append(ids, f.ID)
	}
	if err := db.Err(); err != nil {
		t.Fatalf("advisories could not be read: %v", err)
	}
	return ids
}

// Only the records for the packages an image has are read, and the answer
// is the one a full read gives.
func TestOnlyTheRecordsThatAreNeededAreRead(t *testing.T) {
	dir := t.TempDir()
	writeArchive(t, dir, EcoPyPI, records(700))
	db, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatal(err)
	}
	if db.Count != 703 || db.Content[EcoPyPI] == "" || len(db.Missing([]Ecosystem{EcoPyPI})) != 0 {
		t.Fatalf("count %d, content %q", db.Count, db.Content[EcoPyPI])
	}
	read := func() (n int) {
		for _, r := range db.lazy[0].read {
			if r {
				n++
			}
		}
		return n
	}
	if read() != 0 {
		t.Fatalf("%d records were read before anything was asked for", read())
	}
	if got := found(t, db, "urllib3", "1.26.5"); len(got) != 2 {
		t.Errorf("urllib3 = %v", got)
	}
	if read() != 2 {
		t.Errorf("%d records were read for one package with two advisories", read())
	}
	if got := found(t, db, "urllib3", "2.1.0"); len(got) != 0 {
		t.Errorf("a fixed urllib3 = %v", got)
	}
	if got := found(t, db, "lib300", "1"); len(got) != 1 || read() != 3 {
		t.Errorf("lib300 = %v, %d read", got, read())
	}
	if got := found(t, db, "nothing-known", "1"); len(got) != 0 {
		t.Errorf("an unknown package = %v", got)
	}
}

// The list is kept, and used again only for the archive it was made from.
func TestTheKeptListIsUsedOnlyForItsOwnArchive(t *testing.T) {
	dir := t.TempDir()
	writeArchive(t, dir, EcoPyPI, records(10))
	first, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatal(err)
	}
	list := indexPath(dir, EcoPyPI)
	info, err := os.Stat(list)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the list was not kept privately: %v %v", err, info)
	}
	// A second load reads the list and gives the same digest.
	again, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil || again.Content[EcoPyPI] != first.Content[EcoPyPI] || again.Count != first.Count {
		t.Fatalf("second load: %v", err)
	}
	// A new archive beside the old list: the list is made again, and the
	// new advisory is found.
	next := records(10)
	next["GHSA-dddd.json"] = pypi("GHSA-dddd", "urllib3", "3.0.0")
	writeArchive(t, dir, EcoPyPI, next)
	db, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatal(err)
	}
	if got := found(t, db, "urllib3", "2.9.0"); len(got) != 1 || got[0] != "GHSA-dddd" {
		t.Errorf("after the archive changed: %v", got)
	}
	if db.Content[EcoPyPI] == first.Content[EcoPyPI] {
		t.Error("the digest of the advisories did not move with them")
	}
	// A damaged list is made again, not trusted and not fatal.
	for _, damage := range []string{"not gzip", ""} {
		if err := os.WriteFile(list, []byte(damage), 0o600); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-time.Minute)
		_ = os.Chtimes(list, past, past)
		db, err := Load(dir, []Ecosystem{EcoPyPI})
		if err != nil {
			t.Fatalf("with a damaged list: %v", err)
		}
		if got := found(t, db, "urllib3", "2.9.0"); len(got) != 1 {
			t.Errorf("with a damaged list: %v", got)
		}
	}
	// Nowhere to keep the list: the scan still works.
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(list, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err = Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatalf("with nowhere to keep the list: %v", err)
	}
	if got := found(t, db, "requests", "2.0.0"); len(got) != 1 {
		t.Errorf("with nowhere to keep the list: %v", got)
	}
}

// An archive that changes after it was opened is an error the scan sees.
// It is not a scan that quietly finds less.
func TestAnArchiveThatChangesUnderAScanIsReported(t *testing.T) {
	dir := t.TempDir()
	writeArchive(t, dir, EcoPyPI, records(10))
	db, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatal(err)
	}
	writeArchive(t, dir, EcoPyPI, records(3))
	a := debianAsset("urllib3", "1.26.5")
	a.Platform.Distro, a.Packages[0].Type, a.Packages[0].SourceName = "", "python", ""
	_ = db.Match(a)
	if db.Err() == nil {
		t.Error("the archive was swapped under the scan, and nothing was reported")
	}
}

// A record that is not what an archive may hold stops the load, as it
// always did.
func TestABadRecordStopsTheLoad(t *testing.T) {
	for name, bad := range map[string]map[string]string{
		"not JSON":     {"a.json": "{", "b.json": pypi("GHSA-b", "x", "1")},
		"no id":        {"a.json": `{"affected":[]}`},
		"the same id":  {"a.json": pypi("GHSA-a", "x", "1"), "b.json": pypi("GHSA-a", "y", "1")},
		"not text":     {"a.json": "{\"id\":\"GHSA-a\",\"summary\":\"\xff\"}"},
		"nothing here": {"readme.txt": "no advisories"},
	} {
		dir := t.TempDir()
		writeArchive(t, dir, EcoPyPI, bad)
		if _, err := Load(dir, []Ecosystem{EcoPyPI}); err == nil {
			t.Errorf("%s: the archive was accepted", name)
		}
	}
}

// Several images can be matched against one set of advisories at once.
func TestMatchingAtTheSameTime(t *testing.T) {
	dir := t.TempDir()
	writeArchive(t, dir, EcoPyPI, records(300))
	db, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := debianAsset(fmt.Sprintf("lib%d", i*7), "1")
			a.Platform.Distro, a.Packages[0].Type, a.Packages[0].SourceName = "", "python", ""
			if n := len(db.Match(a)); n != 1 {
				t.Errorf("lib%d: %d findings", i*7, n)
			}
		}()
	}
	wg.Wait()
	if err := db.Err(); err != nil {
		t.Error(err)
	}
}

// A record the publisher has withdrawn is kept in the archive, marked. It
// must not be reported: Canonical withdraws a record when it finds a
// release is not affected after all.
func TestAWithdrawnRecordIsNotReported(t *testing.T) {
	dir := t.TempDir()
	live := pypi("GHSA-live", "urllib3", "1.26.19")
	gone := strings.Replace(pypi("GHSA-gone", "urllib3", "1.26.19"), `"modified"`, `"withdrawn":"2026-11-12T20:46:52Z","modified"`, 1)
	writeArchive(t, dir, EcoPyPI, map[string]string{"GHSA-live.json": live, "GHSA-gone.json": gone})
	db, err := Load(dir, []Ecosystem{EcoPyPI})
	if err != nil {
		t.Fatal(err)
	}
	got := found(t, db, "urllib3", "1.26.0")
	if len(got) != 1 || !strings.Contains(got[0], "GHSA-live") {
		t.Fatalf("found %v, want only the record that still stands", got)
	}
}
