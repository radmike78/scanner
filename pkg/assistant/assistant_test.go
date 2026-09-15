package assistant

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
)

func scored(id, rule string, action finding.Action, value float64) finding.Finding {
	return finding.Finding{
		ID: id, RuleID: rule, Asset: "container_image:sha256:abc",
		Title:    "Remote code execution in libfoo",
		Category: finding.CategoryVulnerability,
		Package:  &finding.PackageRef{PackageID: "p1", Name: "libfoo", Version: "1.0", Type: "rpm"},
		Score:    &finding.Score{Value: value, Action: action, Reason: []string{"because"}},
	}
}

func graph() *asset.Graph {
	return &asset.Graph{Assets: []asset.Asset{{
		ID: "container_image:sha256:abc", Kind: asset.KindContainerImage,
		Name:     "quay.io/acme/app:1.0",
		Platform: asset.Platform{OS: "linux", Distro: "rhel", DistroVersion: "9.4"},
		Packages: []asset.Package{{ID: "p1", Name: "libfoo", Version: "1.0", Type: "rpm"}},
	}}}
}

func TestSecretFindingsNeverReachTheModel(t *testing.T) {
	fs := []finding.Finding{
		scored("f1", "CVE-1", finding.ActionAct, 90),
		{ID: "s1", RuleID: "aws-access-key", Category: finding.CategorySecret,
			Asset: "container_image:sha256:abc", Title: "AKIA...", Score: &finding.Score{Action: finding.ActionAct}},
	}
	pack := Build(fs, graph(), nil, PolicyCard{}, Options{})
	for _, c := range pack.Findings {
		if c.ID == "s1" {
			t.Fatal("secret finding included in an assistant pack: matched material must not leave the control plane")
		}
	}
}

func TestSuppressedFindingsAreExcludedUnlessAskedFor(t *testing.T) {
	fs := []finding.Finding{
		scored("f1", "CVE-1", finding.ActionAct, 90),
		scored("f2", "CVE-2", finding.ActionSuppress, 0),
	}
	if got := len(Build(fs, graph(), nil, PolicyCard{}, Options{}).Findings); got != 1 {
		t.Fatalf("findings = %d, want 1 without suppressed", got)
	}
	if got := len(Build(fs, graph(), nil, PolicyCard{}, Options{IncludeSuppressed: true}).Findings); got != 2 {
		t.Fatalf("findings = %d, want 2 when asked why something is hidden", got)
	}
}

func TestPackIsCappedAndSaysWhatItLeftOut(t *testing.T) {
	var fs []finding.Finding
	for i := 0; i < 10; i++ {
		fs = append(fs, scored("f", "CVE-1", finding.ActionMonitor, float64(i)))
	}
	pack := Build(fs, graph(), nil, PolicyCard{}, Options{MaxFindings: 3})
	if len(pack.Findings) != 3 {
		t.Fatalf("findings = %d, want 3", len(pack.Findings))
	}
	if pack.Omitted.TotalFindings != 10 || pack.Omitted.Included != 3 {
		t.Fatalf("omission note = %+v, want an honest account of the cap", pack.Omitted)
	}
	if pack.Omitted.ByAction["monitor"] != 7 {
		t.Fatalf("omitted by action = %v, want the remainder broken down", pack.Omitted.ByAction)
	}
}

func TestPackIsOrderedByScore(t *testing.T) {
	fs := []finding.Finding{
		scored("low", "CVE-1", finding.ActionMonitor, 10),
		scored("high", "CVE-2", finding.ActionAct, 90),
	}
	pack := Build(fs, graph(), nil, PolicyCard{}, Options{})
	if pack.Findings[0].ID != "high" {
		t.Fatalf("first card = %q, want the highest-ranked finding", pack.Findings[0].ID)
	}
}

func TestArtifactTextIsMarkedUntrusted(t *testing.T) {
	fs := []finding.Finding{scored("f1", "CVE-1", finding.ActionAct, 90)}
	pack := Build(fs, graph(), nil, PolicyCard{}, Options{})
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"title":{"untrusted":"Remote code execution in libfoo"}`) {
		t.Fatalf("advisory text is not labelled untrusted: anyone who can push an image chooses these strings\n%s", raw)
	}
	if !strings.Contains(string(raw), `"name":{"untrusted":"quay.io/acme/app:1.0"}`) {
		t.Fatal("asset name is not labelled untrusted")
	}
}

func TestCoverageTravelsWithThePack(t *testing.T) {
	cov := map[string]correlate.Coverage{
		"container_image:sha256:abc": {
			AssetID: "container_image:sha256:abc", Observed: true, Lossy: true,
			WindowStart: time.Now().Add(-48 * time.Hour), WindowEnd: time.Now(),
		},
	}
	pack := Build([]finding.Finding{scored("f1", "CVE-1", finding.ActionAct, 90)}, graph(), cov, PolicyCard{}, Options{})
	if len(pack.Coverage) != 1 || !pack.Coverage[0].Lossy {
		t.Fatalf("coverage = %+v, want the incomplete window reported so the model can be honest about it", pack.Coverage)
	}
	if pack.Coverage[0].WindowHours < 47 {
		t.Fatalf("window hours = %.1f, want the observed window length", pack.Coverage[0].WindowHours)
	}
}

func TestFocusNarrowsToOneSubject(t *testing.T) {
	fs := []finding.Finding{
		scored("f1", "CVE-2021-44228", finding.ActionAct, 90),
		scored("f2", "CVE-2019-0001", finding.ActionSchedule, 50),
	}
	pack := Build(fs, graph(), nil, PolicyCard{}, Options{Focus: "cve-2021-44228"})
	if len(pack.Findings) != 1 || pack.Findings[0].RuleID != "CVE-2021-44228" {
		t.Fatalf("findings = %+v, want only the focused CVE", pack.Findings)
	}
}

func TestSystemPromptStatesTheNonNegotiables(t *testing.T) {
	for _, want := range []string{"cite", "untrusted", "unobserved", "cannot grant exceptions"} {
		if !strings.Contains(strings.ToLower(SystemPrompt), want) {
			t.Fatalf("system prompt does not cover %q", want)
		}
	}
}

func TestAssistantToolsAreReadOnly(t *testing.T) {
	tools := Tools()
	if len(tools) == 0 {
		t.Fatal("no tools defined")
	}
	for _, tool := range tools {
		if tool.Mutating {
			t.Fatalf("tool %q is mutating: an assistant session must not change state", tool.Name)
		}
		if tool.InputSchema == nil || tool.Description == "" {
			t.Fatalf("tool %q is missing a schema or description", tool.Name)
		}
	}
}
