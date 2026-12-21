package threat

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestKEVAndEPSSLoadFromFilesSoAirGappedIsTheSamePath(t *testing.T) {
	kev := write(t, "kev.json", `{"count":2,"vulnerabilities":[
	  {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Log4Shell","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"},
	  {"cveID":"CVE-2023-4911","vendorProject":"GNU","product":"glibc","vulnerabilityName":"Looney Tunables","dueDate":"2023-11-21"}
	]}`)
	epss := write(t, "epss.csv", "#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2021-44228,0.944120,0.99978\nCVE-2023-4911,0.210000,0.95\n")

	in := Load(context.Background(), kev, epss)
	if len(in.Missing) != 0 {
		t.Fatalf("missing = %v", in.Missing)
	}
	if len(in.KEV) != 2 || len(in.EPSS) != 2 {
		t.Fatalf("loaded kev=%d epss=%d", len(in.KEV), len(in.EPSS))
	}

	out := in.Apply([]finding.Finding{
		{RuleID: "CVE-2021-44228"},
		{RuleID: "CVE-2016-2781"},
	})
	if !out[0].Threat.KEV {
		t.Fatal("a KEV entry was not marked")
	}
	if out[0].Threat.EPSS != 0.944120 {
		t.Fatalf("epss = %v", out[0].Threat.EPSS)
	}
	if out[0].Threat.KEVDueAt.IsZero() {
		t.Fatal("KEV due date not parsed")
	}
	if out[0].Title != "Log4Shell" {
		t.Fatalf("title = %q, want the catalogue name when the advisory had none", out[0].Title)
	}
	if out[1].Threat.KEV || out[1].Threat.EPSS != 0 {
		t.Fatalf("an unlisted CVE was enriched: %+v", out[1].Threat)
	}
}

func TestExploitationDataNeverChangesWhatWasFound(t *testing.T) {
	kev := write(t, "kev.json", `{"vulnerabilities":[{"cveID":"CVE-2021-44228","dueDate":"2021-12-24"}]}`)
	in := Load(context.Background(), kev, "")
	before := []finding.Finding{{RuleID: "CVE-1"}, {RuleID: "CVE-2021-44228"}}
	after := in.Apply(before)
	if len(after) != len(before) {
		t.Fatal("ranking data added or removed findings")
	}
	if before[1].Threat.KEV {
		t.Fatal("the input slice was mutated; scoring inputs must stay reproducible")
	}
}

func TestAMissingSourceIsReportedRatherThanSilentlyDegrading(t *testing.T) {
	in := Load(context.Background(), filepath.Join(t.TempDir(), "absent.json"), "")
	if len(in.Missing) != 1 {
		t.Fatalf("missing = %v, want the failure recorded", in.Missing)
	}
	if !strings.Contains(in.Summary(), "no exploitation data loaded") {
		t.Fatalf("summary = %q, want it to say ranking is weaker without it", in.Summary())
	}
}

func TestAnEmptyCatalogueIsAnError(t *testing.T) {
	kev := write(t, "kev.json", `{"count":0,"vulnerabilities":[]}`)
	in := Load(context.Background(), kev, "")
	if len(in.Missing) != 1 {
		t.Fatal("an empty catalogue was accepted; it would silently rank everything as unexploited")
	}
}

func TestOneSourceFailingDoesNotLoseTheOther(t *testing.T) {
	epss := write(t, "epss.csv", "cve,epss,percentile\nCVE-2021-44228,0.9,0.99\n")
	in := Load(context.Background(), "/nonexistent/kev.json", epss)
	if len(in.EPSS) != 1 {
		t.Fatal("EPSS was lost because KEV failed")
	}
	if len(in.Loaded) != 1 || len(in.Missing) != 1 {
		t.Fatalf("loaded=%v missing=%v", in.Loaded, in.Missing)
	}
}

func TestKEVSnapshotMovesOnlyWhenTheCatalogueDoes(t *testing.T) {
	at := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)
	base := &Intel{KEV: map[string]KEVEntry{
		"CVE-2021-44228": {CVE: "CVE-2021-44228", Name: "Log4Shell"},
	}}
	first := base.States(at)
	if len(first) != 1 || first[0].SourceID != "cisa-kev" {
		t.Fatalf("states = %+v", first)
	}

	// A reworded description is not news.
	reworded := &Intel{KEV: map[string]KEVEntry{
		"CVE-2021-44228": {CVE: "CVE-2021-44228", Name: "Apache Log4j2 RCE", Ransomware: "Known"},
	}}
	if got := reworded.States(at)[0].Snapshot; got != first[0].Snapshot {
		t.Fatalf("snapshot moved on a reworded entry: %q → %q", first[0].Snapshot, got)
	}

	// An addition is.
	added := &Intel{KEV: map[string]KEVEntry{
		"CVE-2021-44228": {CVE: "CVE-2021-44228"},
		"CVE-2026-0001":  {CVE: "CVE-2026-0001"},
	}}
	if got := added.States(at)[0].Snapshot; got == first[0].Snapshot {
		t.Fatalf("snapshot did not move on a new catalogue entry")
	}
}

// EPSS rescores every CVE daily. Treating every third-decimal wobble as news
// is how a change feed becomes unreadable.
func TestEPSSSnapshotIgnoresNoiseAndCatchesRealMoves(t *testing.T) {
	at := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)
	base := &Intel{EPSS: map[string]float64{"CVE-2026-1": 0.412}}
	first := base.States(at)[0].Snapshot

	noise := &Intel{EPSS: map[string]float64{"CVE-2026-1": 0.418}}
	if got := noise.States(at)[0].Snapshot; got != first {
		t.Fatalf("snapshot moved on a 0.006 rescore")
	}

	real := &Intel{EPSS: map[string]float64{"CVE-2026-1": 0.870}}
	if got := real.States(at)[0].Snapshot; got == first {
		t.Fatalf("snapshot did not move on a 0.46 jump")
	}
}

// A source nobody asked for is not a gap; one that was asked for and failed is.
func TestStatesReportAFailedSourceAndStaySilentAboutAnUnrequestedOne(t *testing.T) {
	at := time.Date(2026, 9, 16, 12, 0, 0, 0, time.UTC)

	skipped := &Intel{KEV: map[string]KEVEntry{}, EPSS: map[string]float64{}}
	if got := skipped.States(at); len(got) != 0 {
		t.Fatalf("states = %+v, want nothing for sources that were never requested", got)
	}

	failed := &Intel{
		KEV: map[string]KEVEntry{}, EPSS: map[string]float64{},
		Missing: []string{"CISA KEV (https://example.test): 503"},
	}
	got := failed.States(at)
	if len(got) != 1 || got[0].SourceID != "cisa-kev" || got[0].ConsecutiveFailures != 1 {
		t.Fatalf("states = %+v, want the KEV failure reported", got)
	}
	if got[0].Snapshot != "" {
		t.Fatalf("a source that failed to load has no snapshot to offer")
	}
}

func TestRejectIncompleteIntelligence(t *testing.T) {
	kev := write(t, "kev", `{"count":2,"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`)
	epss := write(t, "epss", "CVE-2021-44228,0.5\nCVE-2022-1000,NaN\n")
	in := Load(t.Context(), kev, epss)
	if len(in.Missing) != 2 || len(in.KEV)+len(in.EPSS) != 0 {
		t.Fatal("partial feed accepted")
	}
	if _, err := open(t.Context(), "http://example.invalid"); err == nil {
		t.Fatal("plaintext feed")
	}
}

func TestFeedFailureIsAtomicAndRedacted(t *testing.T) {
	for _, line := range []string{"CVE-2022-1000", "CVE-2022-1000,garbage", "CVE-2021-44228,0.1"} {
		epss := write(t, "scores", "CVE-2021-44228,0.9\n"+line+"\n")
		in := Load(t.Context(), "https://sensitive@example.invalid", epss)
		if len(in.EPSS) != 0 || len(in.Missing) != 2 || strings.Contains(strings.Join(in.Missing, " "), "sensitive") || len(in.States(time.Now())) != 2 {
			t.Fatal("feed failure not isolated")
		}
	}
}

func TestPublisherTimeAndOfflinePins(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	catalog := func(at time.Time) string {
		return fmt.Sprintf(`{"dateReleased":%q,"count":1,"vulnerabilities":[{"cveID":"CVE-2020-1234"}]}`, at.Format(time.RFC3339))
	}
	scores := func(at time.Time) string {
		return "#model_version:v2025.03.14,score_date:" + at.Format(time.RFC3339) + "\ncve,epss,percentile\nCVE-2020-1234,0.4,0.9\n"
	}
	kev := catalog(now.Add(-time.Hour))
	file := write(t, "private.json", kev)
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write([]byte(scores(now))); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	epss := write(t, "compressed", compressed.String())
	pin := func(body string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(body))) }
	in := LoadPinned(t.Context(), file, epss, pin(kev), pin(compressed.String()), true)
	if len(in.Loaded) != 2 || len(in.Missing) != 0 || !strings.Contains(in.SourceSummary("epss"), pin(compressed.String())) || strings.Contains(in.SourceSummary("cisa-kev"), file) {
		t.Fatal(in.Summary())
	}
	at := now.Add(74 * time.Hour)
	states := in.States(at)
	if !states[0].LastSuccess.Equal(now.Add(-time.Hour)) || !states[1].LastSuccess.Equal(now) || len(feed.Assess(feed.Recorded(feed.DefaultSources(), states), states, at).Blocking()) != 2 {
		t.Fatal("historical bytes refreshed when reported")
	}
	in = LoadPinned(t.Context(), file, epss, pin("wrong"), pin(compressed.String()), true)
	if len(in.KEV) != 0 || len(in.EPSS) != 1 || !strings.Contains(in.Summary(), "SHA-256 mismatch") {
		t.Fatal(in.Summary())
	}
	for _, body := range []string{catalog(now.Add(2 * time.Hour)), catalog(now.Add(-49 * time.Hour)), strings.Replace(kev, `"count":1`, `"count":0`, 1), strings.Replace(kev, `"count":1`, `"count":1,"count":1`, 1), kev + "{}"} {
		failed := Load(t.Context(), write(t, "kev", body), "")
		if len(failed.KEV) != 0 || len(failed.Missing) != 1 || failed.States(now)[0].Snapshot != "" {
			t.Fatal("invalid KEV accepted")
		}
	}
	for _, body := range []string{scores(now.Add(time.Hour)), scores(now.Add(-73 * time.Hour)), strings.Replace(scores(now), "0.9", "NaN", 1), strings.Replace(scores(now), "score_date:", "score_date:bad,score_date:", 1), compressed.String()[:compressed.Len()-3]} {
		failed := Load(t.Context(), "", write(t, "epss", body))
		if len(failed.EPSS) != 0 || len(failed.Missing) != 1 {
			t.Fatal("invalid EPSS accepted")
		}
	}
	in = LoadPinned(t.Context(), KEVURL, EPSSURL, "", "", true)
	if len(in.Missing) != 2 || !strings.Contains(in.Summary(), "offline mode") {
		t.Fatal("remote sources not disabled")
	}
	in = Load(t.Context(), "", write(t, "scores", "CVE-2020-1234,0.1\n"))
	if !in.States(now)[0].LastSuccess.IsZero() || !strings.Contains(in.Summary(), "unknown") {
		t.Fatal("undated legacy input was reported fresh")
	}
}

// CISA dates the catalogue by its last change and publishes on working days.
// A live copy that is three days old on a Monday is complete, and discarding
// it left every scan over a weekend unable to say which flaws are under
// attack. A local file has only its date to vouch for it, so it keeps the
// short budget.
func TestALiveCatalogueSurvivesAQuietWeekend(t *testing.T) {
	weekend := 74 * time.Hour
	if b := staleBudget("cisa-kev", "HTTPS"); b <= weekend || b > 31*24*time.Hour {
		t.Errorf("live KEV budget = %s: it must outlast a weekend and still catch a dead feed", b)
	}
	if b := staleBudget("cisa-kev", "local file"); b >= weekend {
		t.Errorf("local KEV budget = %s: a file's date is the only evidence of its age", b)
	}
	if staleBudget("epss", "HTTPS") != staleBudget("epss", "local file") {
		t.Errorf("EPSS is published daily; a live copy gets no extra allowance")
	}
}
