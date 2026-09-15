package threat

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
