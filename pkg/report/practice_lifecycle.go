package report

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"
	"time"
)

// Dates refer to the named public service window, never an entitlement.
// Window boundaries with less than day precision require manual review.
type serviceWindow struct{ start, last string }

var windows = map[string]map[string]serviceWindow{
	"pg_support": {
		"14": {"2021-09-30", "2026-11-12"}, "15": {"2022-10-13", "2027-11-11"},
		"16": {"2023-09-14", "2028-11-09"}, "17": {"2024-09-26", "2029-11-08"},
		"18": {"2025-09-25", "2030-11-14"}, "19": {"2026-11-19", "2031-11-19"}},
	"debian_lts":       {"11": {"2021-08-14", "2026-08-31"}, "12": {"2023-06-10", "2028-06-30"}, "13": {"2025-08-09", "2030-06-30"}},
	"ubuntu_standard":  {"20.04": {"2020-04", "2025-05"}, "22.04": {"2022-04", "2027-05"}, "24.04": {"2024-04", "2029-05"}, "26.04": {"2026-04", "2031-05"}},
	"windows_extended": {"2016": {"2016-10-15", "2027-01-12"}, "2019": {"2018-11-13", "2029-01-09"}, "2022": {"2021-08-18", "2031-10-14"}, "2025": {"2024-11-01", "2034-11-14"}},
}

func lifecycle(rule PracticeRule, v string, at time.Time) (string, string) {
	key, _, _ := strings.Cut(v, ".")
	if rule.Expect == "ubuntu_standard" {
		parts := strings.Split(v, ".")
		if len(parts) < 2 || len(parts) > 3 || len(parts) == 3 && major(parts[2]) < 0 {
			return "assessment_error", "Use a numeric Ubuntu release such as 24.04."
		}
		key = strings.Join(parts[:2], ".")
	} else if major(v) < 0 {
		return "assessment_error", "Invalid release identifier."
	}
	window, ok := windows[rule.Expect][key]
	day := at.UTC().Format(time.DateOnly)
	if !ok || day < window.start {
		return "manual_verification_required", "Release outside the reviewed lifecycle table."
	}
	if rule.Expect == "ubuntu_standard" {
		day = day[:7]
		if day == window.start || day == window.last {
			return "manual_verification_required", "The publisher specifies a month. Verify the exact boundary."
		}
	}
	if rule.Expect == "windows_extended" && (day == window.start || day == window.last || at.UTC().AddDate(0, 0, -1).Format(time.DateOnly) == window.last) {
		return "manual_verification_required", "Verify the Microsoft Pacific time boundary."
	}
	if day > window.last {
		if rule.Expect == "pg_support" {
			return "fail", "Upstream support ended " + window.last + "."
		}
		return "fail", "Outside the documented window ending " + window.last + ". Verify separate extensions and actual package coverage."
	}
	return "pass", "Within the documented release window through " + window.last + ". Verify edition, architecture, packages, patch level and entitlement separately."
}

func identifyRelease(h *HostEvidence) (string, string) {
	for _, p := range [][2]string{{"red hat enterprise linux ", "rhel"}, {"rhel ", "rhel"}, {"debian ", "debian"}, {"ubuntu ", "ubuntu"}, {"windows server ", "windows_server"}} {
		if (h.OS == "windows") != (p[1] == "windows_server") {
			continue
		}
		if v, ok := strings.CutPrefix(strings.ToLower(h.Release), p[0]); ok {
			return p[1], strings.TrimSuffix(v, " lts")
		}
	}
	return "", ""
}

var reviewDue = time.Date(2027, 3, 14, 0, 0, 0, 0, time.UTC)

// Include the actual date tables in the digest. A lifecycle window edit
// changes the assessment even when the human-readable rule text stays fixed.
func catalogBytes(rules []PracticeRule) ([]byte, error) {
	dates := map[string]map[string][2]string{}
	for name, table := range windows {
		dates[name] = map[string][2]string{}
		for release, window := range table {
			dates[name][release] = [2]string{window.start, window.last}
		}
	}
	return json.Marshal(struct {
		Rules []PracticeRule                  `json:"rules"`
		Dates map[string]map[string][2]string `json:"service_windows"`
	}{rules, dates}, json.Deterministic(true))
}

// WritePracticeCatalog emits exactly the bytes hashed in reports for
// disconnected comparison. It accepts no user-supplied rule definitions.
func WritePracticeCatalog(w io.Writer, version string) error {
	if version != "" && version != practiceVersion && version != legacyCatalog {
		return invalidPractice
	}
	raw, err := catalogBytes(practiceRules(version != legacyCatalog))
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(w, string(raw))
	return err
}
