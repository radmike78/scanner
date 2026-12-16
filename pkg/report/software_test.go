package report

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFileReviewRenewal(t *testing.T) {
	start, err := os.ReadFile("../../testdata/software-review.json")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	a := SoftwareReview{Schema: "krino.software-review/v1", PreviousSHA: fmt.Sprintf("%x", sha256.Sum256(start)), Application: "Synthetic file review", Artifact: "sha256:" + strings.Repeat("a", 64), Issued: now.Add(-time.Minute), Expires: now.Add(time.Hour), Feed: strings.Repeat("b", 64), Source: "Reviewed fixture", Observations: []Observation{{Advisory: "TEST-1", Component: "abc", Installed: "2", Proposal: "demo=3", Disposition: "affected"}}}
	reject := func(old []byte, review SoftwareReview) {
		t.Helper()
		if _, _, _, e := ReviewSoftware(old, review, now); e == nil {
			t.Fatal("accepted invalid review")
		}
	}
	first, p, changes, err := ReviewSoftware(start, a, now)
	if err != nil || len(changes) != 2 || changes[1].FixPath != "" || p.Software != nil {
		t.Fatal(err, changes)
	}
	a.Issued = now
	a.PreviousSHA = fmt.Sprintf("%x", sha256.Sum256(first))
	a.Feed = strings.Repeat("c", 64)
	a.Observations[0].Context = &RiskContext{Advisory: &AdvisoryFacts{Observed: now, Reference: "example", Fix: "vendor_backport"}}
	_, next, changes, err := ReviewSoftware(first, a, now)
	if err != nil || len(changes) != 1 || changes[0].FixPath != "vendor_backport" || changes[0].Reference != "example" || next.History.Retained != 1 {
		t.Fatal(err, changes)
	}
	a.Expires = now.Add(24*time.Hour + 1)
	reject(first, a)
	a.Expires = now.Add(time.Hour)
	a.Observations = append(a.Observations, a.Observations[0])
	reject(first, a)
	a.Observations = a.Observations[:1]
	a.Observations[0].Disposition = "fixed"
	reject(first, a)
	a.Observations = nil
	reject(first, a)
	a.Observations = []Observation{}
	_, empty, _, err := ReviewSoftware(first, a, now)
	if err != nil || empty.Totals.Gaps != 4 || len(empty.History.Absent) != 1 || empty.Review != nil {
		t.Fatal("incomplete cannot close", err)
	}
}
