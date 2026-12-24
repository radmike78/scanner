package match

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/feed"
)

// serve stands in for the archive host. body is read on every request, so a
// test can change what the "upstream" holds between fetches.
func serve(t *testing.T, body *string, status *int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *status != http.StatusOK {
			w.WriteHeader(*status)
			return
		}
		_, _ = w.Write([]byte(*body))
	}))
	prev := baseURL
	baseURL = srv.URL
	t.Cleanup(func() {
		baseURL = prev
		srv.Close()
	})
}

func fetchNow(t *testing.T, dir string, prior []feed.State) []feed.State {
	t.Helper()
	// maxAge 0 forces a real fetch every time, which is the case that has to
	// distinguish new content from an identical re-download.
	got, err := Fetch(context.Background(), dir, []Ecosystem{EcoDebian}, 0, prior)
	if err != nil {
		t.Fatal(err)
	}
	// Debian's tracker is asked first and, in these tests, is not there.
	// What is under test here is the archive.
	var archive []feed.State
	for _, s := range got {
		if s.SourceID == "osv" {
			archive = append(archive, s)
		}
	}
	if len(archive) != 1 {
		t.Fatalf("got %d states", len(archive))
	}
	return archive
}

// The whole re-evaluation design rests on this: downloading the same bytes
// again is not the data changing.
func TestIdenticalRedownloadIsNotAChange(t *testing.T) {
	dir := t.TempDir()
	body, status := "advisories-v1", http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)
	if !strings.HasPrefix(first[0].Snapshot, "sha256:") {
		t.Fatalf("snapshot = %q, want a content digest", first[0].Snapshot)
	}
	if first[0].Scope != string(EcoDebian) {
		t.Fatalf("scope = %q, want the ecosystem named", first[0].Scope)
	}

	second := fetchNow(t, dir, first)
	if second[0].Snapshot != first[0].Snapshot {
		t.Fatalf("snapshot moved on identical content: %q → %q", first[0].Snapshot, second[0].Snapshot)
	}
	if !second[0].LastChange.Equal(first[0].LastChange) {
		t.Fatalf("last_change advanced on identical content: %s → %s", first[0].LastChange, second[0].LastChange)
	}
	if !second[0].LastSuccess.After(first[0].LastSuccess) {
		t.Fatalf("the check itself should still be recorded as successful")
	}
}

func TestChangedContentMovesTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	body, status := "advisories-v1", http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)
	body = "advisories-v2"
	second := fetchNow(t, dir, first)

	if second[0].Snapshot == first[0].Snapshot {
		t.Fatalf("snapshot did not move on changed content")
	}
	if !second[0].LastChange.After(first[0].LastChange) {
		t.Fatalf("last_change should advance when the bytes differ")
	}
}

// A failed refresh leaves a stale answer, not a missing one. Clearing the
// snapshot here would turn "our copy is a day old" into "we have no data".
func TestAFailedRefreshKeepsTheCopyWeHave(t *testing.T) {
	dir := t.TempDir()
	body, status := "advisories-v1", http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)

	status = http.StatusServiceUnavailable
	second := fetchNow(t, dir, first)

	if second[0].Snapshot != first[0].Snapshot {
		t.Fatalf("snapshot = %q, want the previous copy's %q", second[0].Snapshot, first[0].Snapshot)
	}
	if !second[0].LastSuccess.Equal(first[0].LastSuccess) {
		t.Fatalf("last_success must not advance on a failed refresh")
	}
	if second[0].ConsecutiveFailures != 1 || second[0].LastError == "" {
		t.Fatalf("the failure must be recorded: %+v", second[0])
	}

	// And it accumulates, so a source that is quietly down for a week is
	// visible as a source that is down rather than a source that is calm.
	third := fetchNow(t, dir, second)
	if third[0].ConsecutiveFailures != 2 {
		t.Fatalf("consecutive failures = %d, want 2", third[0].ConsecutiveFailures)
	}
}

// The cached path still has to produce a comparable snapshot, or every scan
// that reuses a local archive would look like a first sync.
func TestACachedArchiveStillReportsItsDigest(t *testing.T) {
	dir := t.TempDir()
	body, status := "advisories-v1", http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)

	cached, err := Fetch(context.Background(), dir, []Ecosystem{EcoDebian}, time.Hour, first)
	if err != nil {
		t.Fatal(err)
	}
	if cached[0].Snapshot != first[0].Snapshot {
		t.Fatalf("cached snapshot = %q, want %q", cached[0].Snapshot, first[0].Snapshot)
	}
	if cached[0].ConsecutiveFailures != 0 {
		t.Fatalf("using the local copy is not a failure: %+v", cached[0])
	}
}

func TestDigestChangesAfterManualReplacement(t *testing.T) {
	dir := t.TempDir()
	body, status := "advisories-v1", http.StatusOK
	serve(t, &body, &status)
	first := fetchNow(t, dir, nil)

	// Rewrite the archive underneath the cache the way a manual air-gapped
	// drop would, then read it back through the cached path.
	path := archivePath(dir, EcoDebian)
	if err := os.WriteFile(path, []byte("advisories-dropped-in-by-hand"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Fetch(context.Background(), dir, []Ecosystem{EcoDebian}, time.Hour, first)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Snapshot == first[0].Snapshot {
		t.Fatalf("a hand-replaced archive must produce a new digest, not the cached one")
	}
}

// zipOf builds an advisory archive whose bytes differ every time even when its
// contents do not — which is what the real archive host does, and what makes
// the archive digest the wrong thing to trigger on.
func zipOf(t *testing.T, entries map[string]string, comment string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := zw.SetComment(comment); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entries[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func advisory(id, modified string) string {
	return fmt.Sprintf(`{"id":%q,"modified":%q,"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"}}]}`, id, modified)
}

// The point of Reconcile: a regenerated archive is not a data change.
func TestRegeneratedArchiveWithIdenticalAdvisoriesIsNotAChange(t *testing.T) {
	dir := t.TempDir()
	advisories := map[string]string{
		"DSA-1.json": advisory("DSA-1", "2026-09-01T00:00:00Z"),
		"DSA-2.json": advisory("DSA-2", "2026-09-02T00:00:00Z"),
	}
	body, status := zipOf(t, advisories, "built at 09:00"), http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)
	db, err := Load(dir, []Ecosystem{EcoDebian})
	if err != nil {
		t.Fatal(err)
	}
	first = Reconcile(first, db, nil, time.Now().UTC())

	// Same advisories, repackaged. The zip bytes differ.
	body = zipOf(t, advisories, "built at 10:00")
	second := fetchNow(t, dir, first)
	if second[0].Snapshot == first[0].Snapshot {
		t.Fatalf("this test is not exercising anything: the archives should differ byte for byte")
	}
	db2, err := Load(dir, []Ecosystem{EcoDebian})
	if err != nil {
		t.Fatal(err)
	}
	second = Reconcile(second, db2, first, time.Now().UTC())

	if second[0].Snapshot != first[0].Snapshot {
		t.Fatalf("snapshot moved although no advisory changed: %q → %q", first[0].Snapshot, second[0].Snapshot)
	}
	if !second[0].LastChange.Equal(first[0].LastChange) {
		t.Fatalf("last_change advanced although no advisory changed")
	}
}

func TestAnEditedAdvisoryIsAChange(t *testing.T) {
	dir := t.TempDir()
	body, status := zipOf(t, map[string]string{"DSA-1.json": advisory("DSA-1", "2026-09-01T00:00:00Z")}, "a"), http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)
	db, _ := Load(dir, []Ecosystem{EcoDebian})
	first = Reconcile(first, db, nil, time.Now().UTC())

	body = zipOf(t, map[string]string{"DSA-1.json": advisory("DSA-1", "2026-09-16T00:00:00Z")}, "a")
	second := fetchNow(t, dir, first)
	db2, _ := Load(dir, []Ecosystem{EcoDebian})
	second = Reconcile(second, db2, first, time.Now().UTC())

	if second[0].Snapshot == first[0].Snapshot {
		t.Fatalf("an edited advisory must move the snapshot")
	}
}

func TestANewAdvisoryIsAChange(t *testing.T) {
	dir := t.TempDir()
	body, status := zipOf(t, map[string]string{"DSA-1.json": advisory("DSA-1", "2026-09-01T00:00:00Z")}, "a"), http.StatusOK
	serve(t, &body, &status)

	first := fetchNow(t, dir, nil)
	db, _ := Load(dir, []Ecosystem{EcoDebian})
	first = Reconcile(first, db, nil, time.Now().UTC())

	body = zipOf(t, map[string]string{
		"DSA-1.json": advisory("DSA-1", "2026-09-01T00:00:00Z"),
		"DSA-2.json": advisory("DSA-2", "2026-09-16T00:00:00Z"),
	}, "a")
	second := fetchNow(t, dir, first)
	db2, _ := Load(dir, []Ecosystem{EcoDebian})
	second = Reconcile(second, db2, first, time.Now().UTC())

	if second[0].Snapshot == first[0].Snapshot {
		t.Fatalf("a new advisory must move the snapshot")
	}
}

// A failed scope has nothing parsed to describe, and overwriting its snapshot
// would erase the record of which copy the stale answers came from.
func TestReconcileLeavesAFailedScopeAlone(t *testing.T) {
	failed := feed.State{SourceID: "osv", Scope: string(EcoDebian), Snapshot: "sha256:previous",
		ConsecutiveFailures: 1, LastError: "timeout"}
	db := &DB{Content: map[Ecosystem]string{EcoDebian: "sha256:parsed"}, Loaded: []Ecosystem{EcoDebian}}

	got := Reconcile([]feed.State{failed}, db, nil, time.Now().UTC())
	if got[0].Snapshot != "sha256:previous" {
		t.Fatalf("snapshot = %q, want the copy the stale answers came from", got[0].Snapshot)
	}
}

func TestReconcileIgnoresSourcesItDoesNotSpeakFor(t *testing.T) {
	kev := feed.State{SourceID: "cisa-kev", Snapshot: "sha256:kev"}
	db := &DB{Content: map[Ecosystem]string{EcoDebian: "sha256:parsed"}, Loaded: []Ecosystem{EcoDebian}}
	got := Reconcile([]feed.State{kev}, db, nil, time.Now().UTC())
	if got[0].Snapshot != "sha256:kev" {
		t.Fatalf("snapshot = %q, want the KEV state untouched", got[0].Snapshot)
	}
}

func TestDigestIgnoresForgedSidecarAndPreservedTimestamp(t *testing.T) {
	dir := t.TempDir()
	p := archivePath(dir, EcoDebian)
	if err := os.WriteFile(p, []byte("aaaa"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	before, err := digestOf(p)
	if err != nil {
		t.Fatal(err)
	}
	stale := fmt.Sprintf("%d:%d %s\n", info.Size(), info.ModTime().UnixNano(), before)
	if err := os.WriteFile(p+".digest", []byte(stale), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("bbbb"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, err := digestOf(p)
	if err != nil || after == before {
		t.Fatal("digest sidecar trusted")
	}
	future := time.Now().Add(48 * time.Hour)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	if _, valid := cachedArchive(p, time.Hour); valid {
		t.Fatal("future cache hit")
	}
	if _, err := digestOf(p); err == nil {
		t.Fatal("future feed accepted")
	}
}

func TestArchiveContentBindingAndFailures(t *testing.T) {
	dir := t.TempDir()
	write := func(rows map[string]string) (*DB, error) {
		if err := os.WriteFile(archivePath(dir, EcoDebian), []byte(zipOf(t, rows, "")), 0600); err != nil {
			t.Fatal(err)
		}
		return Load(dir, []Ecosystem{EcoDebian})
	}
	valid := advisory("entry", "2026-12-11T01:00:00Z")
	a, err := write(map[string]string{"a.json": valid})
	if err != nil {
		t.Fatal(err)
	}
	b, err := write(map[string]string{"a.json": strings.Replace(valid, "openssl", "example", 1)})
	if err != nil || a.Content[EcoDebian] == b.Content[EcoDebian] {
		t.Fatal("body edit ignored")
	}
	for _, rows := range []map[string]string{{}, {"x.json": "null"}, {"a.json": valid, "b.json": "{"}, {"a.json": valid + " {}"}, {"a.json": valid, "b.json": valid}} {
		if db, err := write(rows); err == nil || db != nil {
			t.Fatal("invalid feed reported loaded")
		}
	}
	if _, err := Load(dir, []Ecosystem{"Oracle Linux:../outside"}); err == nil {
		t.Fatal("unsafe release")
	}
	if _, err := Fetch(t.Context(), dir, []Ecosystem{"../outside"}, time.Hour, nil); err == nil {
		t.Fatal("unsafe fetch")
	}
	var buf bytes.Buffer
	if err := copyBounded(&buf, strings.NewReader("12345"), 4); err == nil {
		t.Fatal("oversized fetch")
	}
	f := &zip.File{FileHeader: zip.FileHeader{UncompressedSize64: maxAdvisoryBytes + 1}}
	if _, _, _, err := readAdvisory(f, uint64(maxExpandedBytes), nil); err == nil {
		t.Fatal("oversized record")
	}
	f.UncompressedSize64 = 5
	if _, _, _, err := readAdvisory(f, 4, nil); err == nil {
		t.Fatal("aggregate expansion limit ignored")
	}
}

func TestRepositorySnapshotAndIntegrity(t *testing.T) {
	dir := t.TempDir()
	eco := repoEcosystem("ol", "9")
	path := repoDataPath(dir, eco)
	if err := writeEntries(path, []repoRecord{{ID: "first"}}); err != nil {
		t.Fatal(err)
	}
	before := fetchRepoAdvisories(t.Context(), dir, eco, time.Hour, feed.State{})
	if err := writeEntries(path, []repoRecord{{ID: "second"}}); err != nil {
		t.Fatal(err)
	}
	after := fetchRepoAdvisories(t.Context(), dir, eco, time.Hour, before)
	if after.Snapshot == "" || after.Snapshot == before.Snapshot {
		t.Fatal("stale snapshot")
	}
	if got, digest, err := readEntries(path); err != nil || digest != after.Snapshot || len(got) != 1 || got[0].ID != "second" {
		t.Fatal("valid records unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-8] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readEntries(path); err == nil {
		t.Fatal("corrupt gzip checksum")
	}
}

func BenchmarkDigestRecheck(b *testing.B) {
	data := bytes.Repeat([]byte("12345678"), 1<<20)
	path := archivePath(b.TempDir(), EcoDebian)
	if err := os.WriteFile(path, data, 0600); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := digestOf(path); err != nil {
			b.Fatal(err)
		}
	}
}
