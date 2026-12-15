package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func feedBundle(t *testing.T, feeds string) string {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	return writeBundle(t, fmt.Sprintf(`{"graph":{"assets":[{"id":"container_image:sha256:abc","kind":"container_image",
		"source":{"collector":"registry"},"collected_at":%q}]},"feeds":[%s]}`, now, feeds))
}

func state(source, scope string, synced time.Time, failures int) string {
	s := fmt.Sprintf(`{"source_id":%q,"scope":%q,"snapshot":"sha256:aa","last_attempt":%q`, source, scope, synced.Format(time.RFC3339))
	if !synced.IsZero() && failures == 0 {
		s += fmt.Sprintf(`,"last_success":%q`, synced.Format(time.RFC3339))
	}
	if failures > 0 {
		s += fmt.Sprintf(`,"consecutive_failures":%d,"last_error":"503 from the archive host"`, failures)
	}
	return s + "}"
}

// Data synced moments ago must pass. Before, the 13 sources this build does
// not fetch were judged as never synced, and the gate could never pass.
func TestFreshDataPassesTheFreshnessGate(t *testing.T) {
	now := time.Now().UTC()
	b := feedBundle(t, state("osv", "Debian", now, 0)+","+state("cisa-kev", "", now, 0)+","+state("epss", "", now, 0))
	quiet(t)
	if err := run([]string{"triage", "--bundle", b, "--format", "json", "--fail-on-stale"}); err != nil {
		t.Fatalf("fresh data failed the gate: %v", err)
	}
}

func TestStaleDataFailsTheFreshnessGate(t *testing.T) {
	b := feedBundle(t, state("osv", "Debian", time.Now().UTC().Add(-72*time.Hour), 0))
	quiet(t)
	err := run([]string{"triage", "--bundle", b, "--format", "json", "--fail-on-stale"})
	if err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("3-day-old OSV data passed the gate: %v", err)
	}
}

// A source the scan tried and failed to fetch is recorded, so it still blocks.
func TestAFailedFetchFailsTheFreshnessGate(t *testing.T) {
	b := feedBundle(t, state("osv", "Debian", time.Now().UTC(), 0)+","+state("osv", "Alpine", time.Now().UTC(), 2))
	quiet(t)
	if err := run([]string{"triage", "--bundle", b, "--format", "json", "--fail-on-stale"}); err == nil {
		t.Fatalf("an Alpine archive that failed to download passed the gate")
	}
}

func TestFeedsNeedsABundle(t *testing.T) {
	err := run([]string{"feeds"})
	if err == nil || !strings.Contains(err.Error(), "--bundle") {
		t.Fatalf("feeds without a bundle should say what it needs: %v", err)
	}
}

func TestCheckRankingFeed(t *testing.T) {
	quiet(t)
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	body := fmt.Sprintf(`{"dateReleased":%q,"count":1,"vulnerabilities":[{"cveID":"CVE-2020-1000"}]}`, at)
	path := writeBundle(t, body)
	if err := run([]string{"feeds", "--kev", path}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--kev", path, "--kev-sha256", strings.Repeat("0", 64)}, {"--kev", path, "--bundle", path}, {"--epss", "https://example.invalid/"}, {"--epss-sha256", "x"}, {"--kev", path, "--due"}, {"--kev", writeBundle(t, strings.Replace(body, at, "2020-01-01T00:00:00Z", 1))}} {
		if err := run(append([]string{"feeds"}, args...)); err == nil {
			t.Fatal("invalid or stale input accepted")
		}
	}
}
func TestFutureFeedCannotPass(t *testing.T) {
	b := feedBundle(t, state("epss", "", time.Now().UTC().Add(time.Hour), 0))
	quiet(t)
	if err := run([]string{"triage", "--bundle", b, "--format", "json", "--fail-on-stale"}); err == nil {
		t.Fatal("future sync accepted")
	}
}
