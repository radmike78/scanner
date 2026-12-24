package threat

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

// The check written by hand says what the pattern says.
func TestCheckingACVENumberByHandAgreesWithThePattern(t *testing.T) {
	for _, s := range []string{"CVE-2026-1234", "CVE-2026-123", "CVE-2026-12345678901234567890", "CVE-2026-1234567890123456789", "cve-2026-1234", "CVE-20261-234", "CVE-2026_1234",
		"CVE-2026-12a4", "CVE-202X-1234", "", "CVE-", "CVE-2026-", "XCVE-2026-1234", "CVE-2026-1234 ", "CVE-2026-1234\n", "CVE-2026-１２３４", "GHSA-2026-1234", "CVE-0000-0000"} {
		if isCVE(s) != cveID.MatchString(s) {
			t.Errorf("%q: by hand %v, the pattern %v", s, isCVE(s), cveID.MatchString(s))
		}
	}
}

func FuzzCVENumber(f *testing.F) {
	f.Add("CVE-2026-1234")
	f.Add("CVE-2026-12345678901234567890")
	f.Fuzz(func(t *testing.T, s string) {
		if isCVE(s) != cveID.MatchString(s) {
			t.Fatalf("%q: by hand %v, the pattern %v", s, isCVE(s), cveID.MatchString(s))
		}
	})
}

// The digest of the scores is the one the plainer way of writing it gave.
func TestTheScoreDigestIsUnchanged(t *testing.T) {
	in := &Intel{EPSS: map[string]float64{"CVE-2026-0001": 0.00049, "CVE-2026-0002": 0.97531, "CVE-2025-9999": 0, "CVE-2024-0003": 1, "CVE-2026-0004": 0.005, "CVE-2026-0005": 0.015, "CVE-2026-0006": 0.123456789}}
	var got string
	for _, st := range in.States(time.Now()) {
		if st.SourceID == "epss" {
			got = st.Snapshot
		}
	}
	h := sha256.New()
	for _, cve := range []string{"CVE-2024-0003", "CVE-2025-9999", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006"} {
		fmt.Fprintf(h, "%s=%.0f\n", cve, in.EPSS[cve]/EPSSStep)
	}
	if want := fmt.Sprintf("sha256:%x", h.Sum(nil)); got != want {
		t.Errorf("digest = %s, want %s", got, want)
	}
}
