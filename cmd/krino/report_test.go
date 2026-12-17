package main

import (
	"strings"
	"testing"
)

func TestReportCommand(t *testing.T) {
	const file = "../../testdata/portfolio.json"
	var out strings.Builder
	err := reportCmd(&out, []string{"--snapshot", file, "--application", "Billing", "--previous", "../../testdata/portfolio-previous.json", "--require-complete", "--format", "html"})
	if err == nil || !strings.Contains(err.Error(), "incomplete coverage") || !strings.Contains(out.String(), "DEMO-099") || strings.Contains(out.String(), "Forecast") {
		t.Fatal("expected filtered report and nonzero coverage gate", err)
	}
	for _, args := range [][]string{nil, {"--snapshot", file, "--review-key", file}, {"--snapshot", file, "--review", file, "--review-signature", file, "--review-key", file}, {"--snapshot", file, "--bundle", file}, {"--snapshot", file, "--previous", file}, {"--snapshot", file, "--format", "pdf"}, {"--bundle", "."}, {"--snapshot", file, "extra"}} {
		out.Reset()
		if reportCmd(&out, args) == nil || out.Len() != 0 {
			t.Fatal("invalid invocation produced output", args)
		}
	}
}

func TestCatalogCLI(t *testing.T) {
	var out strings.Builder
	if reportCmd(&out, []string{"--format", "catalog"}) != nil || !strings.Contains(out.String(), "KR-ESX-1") {
		t.Fatal("catalog export")
	}
	out.Reset()
	if reportCmd(&out, []string{"--snapshot", "../../testdata/portfolio.json", "--practice-catalog", "krino.practices/v1.0"}) != nil || strings.Contains(out.String(), "KR-OCI-2") || !strings.Contains(out.String(), "archived") {
		t.Fatal("historical replay")
	}
	for _, args := range [][]string{{"--format", "catalog", "--require-complete"}, {"--format", "catalog", "--practice-catalog", "arbitrary"}, {"--snapshot", "../../testdata/portfolio.json", "--previous-practice-catalog", "krino.practices/v1.0"}} {
		if reportCmd(&out, args) == nil {
			t.Fatal(args)
		}
	}
}

func TestImportScannerScope(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"clair,trivy,grype,krino", true}, {"grype", false}, {"", false}, {"krino,trivy,grype,clair,clair", false},
	} {
		var out strings.Builder
		args := []string{"--input", "../../testdata/results.json", "--scanners", test.value}
		err := importResultsCmd(&out, args)
		if (err == nil) != test.valid || (out.Len() > 0) != test.valid {
			t.Fatal(test, err)
		}
	}
	var out strings.Builder
	if importResultsCmd(&out, []string{"--input", "../../testdata/results.json", "--scanners", "krino", "--scanners", "trivy"}) == nil || out.Len() != 0 {
		t.Fatal("duplicate flag accepted")
	}
}
