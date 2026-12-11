package main

import (
	"strings"
	"testing"
)

func TestOfflineTasks(t *testing.T) {
	for _, tc := range []struct{ query, want string }{
		{"", "What are you looking to do?"}, {"--all", "Export reports"}, {"How do I verify a fix?", "--dry-run"}, {"Please review my risks.", "krino triage"}, {"check compliance", "Unavailable"}, {"Can you scan containers?", "Scan a workload"},
	} {
		var b strings.Builder
		if err := tasks(&b, strings.Fields(tc.query)); err != nil || !strings.Contains(b.String(), tc.want) {
			t.Errorf("%q: %v %s", tc.query, err, b.String())
		}
	}
	for _, q := range []string{"please", "???", "missingtask"} {
		var b strings.Builder
		if tasks(&b, []string{q}) == nil {
			t.Errorf("unexpected match for %q", q)
		}
	}
}
