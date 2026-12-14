package threat

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
