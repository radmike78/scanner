package main

import (
	"strings"
	"testing"
)

// assess takes exactly one thing to look at. Anything else is a usage error
// caught before any network or credential is touched.
func TestAssessNeedsExactlyOneTarget(t *testing.T) {
	for name, args := range map[string][]string{
		"nothing":              {},
		"image and cluster":    {"alpine:3.20", "--cluster", "prod"},
		"cluster and registry": {"--cluster", "prod", "--registry", "harbor"},
	} {
		if err := assessCmd(args); err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Errorf("%s: err = %v, want a usage error", name, err)
		}
	}
	for name, args := range map[string][]string{
		"mission": {"alpine:3.20", "--mission", "critical"},
		"fail-on": {"--fail-on", "watch", "alpine:3.20"},
		"format":  {"alpine:3.20", "--format", "pdf"},
	} {
		if err := assessCmd(args); err == nil || !strings.Contains(err.Error(), name) && !strings.Contains(err.Error(), "format") {
			t.Errorf("%s: err = %v, want the option rejected", name, err)
		}
	}
}
