package bundle_test

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/report"
)

// These exercise the whole pipeline over the shipped example bundles, which is
// also what the README output is generated from.
func pipeline(t *testing.T, path string) ([]finding.Finding, map[string]correlate.Coverage) {
	t.Helper()
	b, err := bundle.Load(path)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	corr := correlate.Correlate(&b.Graph, b.Batches)
	return prioritize.Apply(corr.Apply(b.Findings), &b.Graph, prioritize.DefaultPolicy()), corr.Coverage
}

func get(t *testing.T, fs []finding.Finding, rule string) finding.Finding {
	t.Helper()
	for _, f := range fs {
		if f.RuleID == rule {
			return f
		}
	}
	t.Fatalf("finding %s not found", rule)
	return finding.Finding{}
}

func TestLinuxExampleRanksOnEvidenceNotSeverity(t *testing.T) {
	fs, _ := pipeline(t, "../../testdata/example-bundle.json")

	log4j := get(t, fs, "CVE-2021-44228")
	if log4j.Score.Action != finding.ActionAct || log4j.Reachability != finding.ReachabilityLoaded {
		t.Fatalf("log4j: action=%q reachability=%q, want act_now on loaded code", log4j.Score.Action, log4j.Reachability)
	}

	// A critical CVSS score on a package nothing loaded ranks below a medium
	// one that does. That inversion is the entire point of the tool.
	zlib := get(t, fs, "CVE-2022-37434")
	if zlib.Severity != finding.SeverityCritical {
		t.Fatalf("zlib severity = %q, want the example to keep a critical here", zlib.Severity)
	}
	if zlib.Score.Value >= log4j.Score.Value {
		t.Fatalf("unused critical (%.1f) ranks at or above an exploited loaded one (%.1f)", zlib.Score.Value, log4j.Score.Value)
	}

	openssl := get(t, fs, "CVE-2024-2511")
	if openssl.Score.Action != finding.ActionSuppress || openssl.Score.SuppressedBy == "" {
		t.Fatalf("openssl: action=%q suppressedBy=%q, want a cited vendor suppression",
			openssl.Score.Action, openssl.Score.SuppressedBy)
	}

	glibc := get(t, fs, "CVE-2023-4911")
	if glibc.Score.Action != finding.ActionMonitor {
		t.Fatalf("glibc: action=%q, want monitor for a wont_fix package nothing loaded", glibc.Score.Action)
	}

	requests := get(t, fs, "CVE-2018-18074")
	if !requests.Drift {
		t.Fatal("requests finding is not flagged as drift; it was pip-installed at runtime")
	}
	if !strings.Contains(strings.Join(requests.Score.Reason, " "), "not in the image") {
		t.Fatalf("drift not explained: %v", requests.Score.Reason)
	}

	s := report.Summarize(fs)
	if s.Act != 1 {
		t.Fatalf("act_now = %d, want exactly 1 out of %d findings", s.Act, s.Total)
	}
}

func TestWindowsExampleHandlesServicingStateAndMissingSensors(t *testing.T) {
	fs, cov := pipeline(t, "../../testdata/windows-bundle.json")

	patched := get(t, fs, "CVE-2024-21320")
	if patched.Score.Action != finding.ActionSuppress {
		t.Fatalf("action = %q, want suppressed: MSRC says the installed KB already carries the fix", patched.Score.Action)
	}

	kev := get(t, fs, "CVE-2023-36802")
	if kev.Score.Action != finding.ActionAct {
		t.Fatalf("action = %q, want act_now for a KEV entry on an internet-exposed VM", kev.Score.Action)
	}

	cpe := get(t, fs, "CVE-2024-38063")
	if !strings.Contains(strings.Join(cpe.Score.Reason, " "), "NVD CPE data") {
		t.Fatalf("reason = %v, want the Windows servicing caveat on an NVD-only match", cpe.Score.Reason)
	}

	// No ETW sensor is deployed on the Windows node, so nothing may be demoted
	// for lack of runtime evidence.
	for _, f := range fs {
		if f.Reachability == finding.ReachabilityInstalled {
			t.Fatalf("%s demoted to installed_only with no Windows sensor deployed", f.RuleID)
		}
	}
	if len(cov) != 0 {
		t.Fatalf("coverage = %v, want none: no agent reported for these assets", cov)
	}
}

func TestBundleRejectsUnknownFields(t *testing.T) {
	_, err := bundle.Read(strings.NewReader(`{"graph":{"assets":[]},"typo":1}`))
	if err == nil {
		t.Fatal("unknown field accepted: a silently ignored field is a silently dropped finding")
	}
}
