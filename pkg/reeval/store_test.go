package reeval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

func TestFileStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	rec := &Record{
		Asset:    debianAsset("container_image:sha256:9f2c1b0e"),
		Findings: []finding.Finding{vuln("container_image:sha256:9f2c1b0e", "CVE-2026-1", nil)},
		Feeds:    []feed.State{state("Debian", "sha256:aa")},
	}
	if err := s.Put(rec); err != nil {
		t.Fatal(err)
	}

	got, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("listed %d records", len(got))
	}
	if got[0].Asset.ID != rec.Asset.ID || len(got[0].Findings) != 1 || got[0].Feeds[0].Snapshot != "sha256:aa" {
		t.Fatalf("round trip lost data: %+v", got[0])
	}
	// StoredAt defaults to when the inventory was collected, not when it was
	// written — the gap between the two is the window this closes.
	if !got[0].StoredAt.Equal(rec.Asset.CollectedAt) {
		t.Fatalf("stored_at = %s, want the collection time %s", got[0].StoredAt, rec.Asset.CollectedAt)
	}
}

func TestPutReplacesTheSameAsset(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewFileStore(dir)
	id := "img:1"

	_ = s.Put(&Record{Asset: debianAsset(id), Findings: []finding.Finding{vuln(id, "CVE-2026-1", nil)}})
	_ = s.Put(&Record{Asset: debianAsset(id), Findings: []finding.Finding{
		vuln(id, "CVE-2026-1", nil), vuln(id, "CVE-2026-2", nil),
	}})

	got, _ := s.List()
	if len(got) != 1 {
		t.Fatalf("listed %d records, want one per asset", len(got))
	}
	if len(got[0].Findings) != 2 {
		t.Fatalf("findings = %d, want the second write to win", len(got[0].Findings))
	}
}

// An asset that has quietly stopped being evaluated is the worst failure this
// package can have, so an unreadable record is loud.
func TestAnUnreadableRecordIsFatalNotSkipped(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewFileStore(dir)
	_ = s.Put(&Record{Asset: debianAsset("img:1")})
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := s.List()
	if err == nil {
		t.Fatalf("a corrupt record must not be silently skipped")
	}
	if !strings.Contains(err.Error(), "silently stops being evaluated") {
		t.Fatalf("err = %v, want it to say why this is fatal", err)
	}
}

func TestIDsThatSanitizeAlikeStayApart(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewFileStore(dir)
	_ = s.Put(&Record{Asset: debianAsset("registry.test/app:1.0")})
	_ = s.Put(&Record{Asset: debianAsset("registry.test/app@1.0")})

	got, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("listed %d records, want both — the filenames must not collide", len(got))
	}
}

func TestPutRejectsARecordWithNoAsset(t *testing.T) {
	s, _ := NewFileStore(t.TempDir())
	if err := s.Put(&Record{}); err == nil {
		t.Fatalf("want an error for a record with no asset ID")
	}
}

func TestListOfAMissingDirectoryIsEmptyNotAnError(t *testing.T) {
	s := &FileStore{Dir: filepath.Join(t.TempDir(), "never-created")}
	got, err := s.List()
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v — a store nobody has written to yet is empty", got, err)
	}
}

// A scope only counts as unchanged if it is unchanged for everything being
// compared against it, so the oldest snapshot is the one to compare from.
func TestLatestTakesTheOldestSnapshotPerScope(t *testing.T) {
	older := feed.State{SourceID: "osv", Scope: "Debian", Snapshot: "sha256:old", LastSuccess: now.Add(-48 * time.Hour)}
	newer := feed.State{SourceID: "osv", Scope: "Debian", Snapshot: "sha256:new", LastSuccess: now}

	got := Latest([]*Record{
		{Asset: debianAsset("a"), Feeds: []feed.State{newer}},
		{Asset: debianAsset("b"), Feeds: []feed.State{older}},
	})
	if len(got) != 1 || got[0].Snapshot != "sha256:old" {
		t.Fatalf("Latest() = %+v, want the oldest snapshot", got)
	}
}

func TestSaveWritesEveryRecord(t *testing.T) {
	dir := t.TempDir()
	s, _ := NewFileStore(dir)
	recs := []*Record{{Asset: debianAsset("a")}, {Asset: debianAsset("b")}}
	if err := Save(s, recs); err != nil {
		t.Fatal(err)
	}
	got, _ := s.List()
	if len(got) != 2 {
		t.Fatalf("listed %d", len(got))
	}
}

func TestMemStoreBehavesLikeTheFileStore(t *testing.T) {
	s := NewMemStore()
	if err := s.Put(&Record{Asset: debianAsset("a")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(&Record{Asset: debianAsset("a")}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.List()
	if len(got) != 1 {
		t.Fatalf("listed %d, want one per asset", len(got))
	}
	if err := s.Put(&Record{}); err == nil {
		t.Fatalf("want an error for a record with no asset ID")
	}
}

func TestRejectMisboundInventory(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(&Record{Asset: debianAsset("one")}); err != nil {
		t.Fatal(err)
	}
	one, two := filepath.Join(dir, filename("one")), filepath.Join(dir, filename("two"))
	if err := os.Rename(one, two); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil {
		t.Fatal("renamed inventory accepted")
	}
	if err := os.Rename(two, one); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(one, two); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(); err == nil {
		t.Fatal("indirect inventory accepted")
	}
}
