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
