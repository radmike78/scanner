package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/verify"
)

func TestVerificationExit(t *testing.T) {
	for _, v := range []verify.Verdict{verify.VerdictPass, verify.VerdictPassWithWarnings} {
		if err := verificationExit(v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []verify.Verdict{verify.VerdictFailed, verify.VerdictIncompatible, verify.VerdictInconclusive, "", "unknown"} {
		if verificationExit(v) == nil {
			t.Errorf("successful exit for %q", v)
		}
	}
}

func TestPrivateVerificationSummary(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "fix-demo")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "result.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	r := &verify.Result{EvidenceID: "fingerprint", FindingID: "DEMO", Headline: "test complete", Verdict: verify.VerdictPass, Logs: "private-log", Containerfile: "private-source"}
	if err := verify.SaveSummary(dir, r); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatal("public record")
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("unsafe result", err)
	}
	if got := loadResults(parent)[r.EvidenceID]; got == nil || got.Verdict != verify.VerdictPass {
		t.Fatal(got)
	}
	dup := filepath.Join(parent, "fix-other")
	if err := os.Mkdir(dup, 0700); err != nil {
		t.Fatal(err)
	}
	if err := verify.SaveSummary(dup, r); err != nil {
		t.Fatal(err)
	}
	if got := loadResults(parent)[r.EvidenceID]; got == nil || got.Verdict != verify.VerdictInconclusive {
		t.Fatal(got)
	}
}
