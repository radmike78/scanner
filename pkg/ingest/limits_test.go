package ingest

import (
	"strings"
	"testing"
)

func TestReportBoundaries(t *testing.T) {
	for _, raw := range []string{
		`{"matches":null}`, `{"runs":[]}`, `{"matches":[],"matches":[]}`, `{"runs":[{}]}`,
		`{"SchemaVersion":2,"Results":null}`, `{"SchemaVersion":3,"Results":[]}`,
		`{"matches":[],"runs":[]}`, `{"matches":[]}{}`, `{"matches":[null]}`,
		`{"matches":[{"vulnerability":{"id":"private-sentinel","fix":{"versions":[{}]}}}]}`,
		strings.Repeat("[", 65) + strings.Repeat("]", 65),
		`{"matches":[` + strings.Repeat("{},", 100001) + `{}]}`,
		strings.Repeat(" ", maxReportBytes+1),
	} {
		r, err := Parse([]byte(raw), image())
		if r != nil || err == nil || strings.Contains(err.Error(), "private-sentinel") {
			t.Error("accepted ambiguous or over-budget input, or exposed a value")
		}
	}
	if _, err := Parse([]byte(grypeReport), nil); err == nil {
		t.Fatal("accepted missing asset")
	}
}
