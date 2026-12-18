package report

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestAdvisoryGrounding(t *testing.T) {
	raw := sample(t, "coordination")
	data := bytes.Replace(raw, []byte(`"cvss":6.4`), []byte(`"cvss":6.4,"advisory_evidence":{"evidence_ref":"review-1","observed_at":"2026-12-10T01:00:00Z","cwe":"CWE-79","cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N","fix_path":"vendor_backport","maturity":"in_the_wild"}`), 1)
	f := readSample(t, data, "").Findings[0]
	q := f.Intelligence
	if !q.Wild || q.Incident || q.Function || !q.Reachable || q.Conditions == nil || q.Conditions.Confidentiality != "low" || !strings.Contains(q.Mechanism, "CWE-79") {
		t.Fatal(q)
	}
	for _, change := range [][2]string{{"2026-12-10", "2030-12-10"}, {"in_the_wild", "assumed"}, {"AV:N", "AV:N/AV:L"}, {"CWE-79", "arbitrary"}, {"S:C", "S:X"}, {"AC:L", "OTHER:L"}, {"UI:R", "UI:A"}} {
		if _, err := ReadPortfolio(bytes.NewReader(bytes.Replace(data, []byte(change[0]), []byte(change[1]), 1)), false, ""); err == nil {
			t.Fatal(change)
		}
	}
	incident := bytes.Replace(data, []byte(`"maturity":"in_the_wild"`), []byte(`"incident":"suspected"`), 1)
	p := readSample(t, incident, "")
	if !p.Findings[0].Intelligence.Incident || p.Findings[0].Risk.Level != "Urgent" || len(p.Campaigns[0].Blocks) < 2 {
		t.Fatal(p.Campaigns)
	}
}
func TestCampaignPlanning(t *testing.T) {
	data := sample(t, "coordination")
	p := readSample(t, data, "")
	if len(p.Campaigns) != 2 || p.Campaigns[0].Wave != 1 || len(p.Campaigns[0].Advisories) != 2 || p.Campaigns[1].Wave != 2 {
		t.Fatal(p.Campaigns)
	}
	data = bytes.Replace(data, []byte(`,"review_after":["catalog-api"]`), nil, 1)
	data = bytes.ReplaceAll(data, []byte(`"expected":`), []byte(`"maintenance":{"owner":"ops","window_start":"2026-12-14T00:00:00Z","window_end":"2026-12-14T01:00:00Z","restart":"reboot","rollback_ref":"restore-1","redundant":true},"expected":`))
	p = readSample(t, data, "")
	if len(p.Campaigns) != 1 || p.Campaigns[0].Security != "Urgent" || p.Campaigns[0].ChangeRisk != "Elevated" || len(p.Campaigns[0].Findings) != 3 || len(p.Campaigns[0].Blocks) > 0 {
		t.Fatal(p.Campaigns)
	}
	bad := bytes.Replace(data, []byte("2026-12-14T01"), []byte("2026-12-13T01"), 1)
	if _, err := ReadPortfolio(bytes.NewReader(bad), false, ""); err == nil {
		t.Fatal("accepted inverted window")
	}
	p = readSample(t, bytes.Replace(data, []byte("2026-12-14T00"), []byte("2026-12-13T00"), 1), "Checkout")
	if len(p.Maintenance) != 1 || len(p.Campaigns[0].Assets) != 1 {
		t.Fatal("scope leak")
	}
}

func TestCampaignScopeIsolation(t *testing.T) {
	raw := bytes.Replace(sample(t, "coordination"), []byte(`,"review_after":["catalog-api"]`), nil, 1)
	for _, pair := range [][2]string{{"generic\",\"distribution", "deb\",\"distribution"}, {"debian-13", "debian-12"}, {"linux/amd64", "linux/arm64"}, {"catalog-1", "catalog-2"}, {`,"package_scope":{"ecosystem":"generic","distribution":"debian-13","platform":"linux/amd64","stream":"catalog-1"}`, ""}} {
		p := readSample(t, bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 2), "")
		if len(p.Shared) != 0 || len(p.Campaigns) != 2 || len(p.Campaigns[0].Assets) != 1 || len(p.Campaigns[1].Assets) != 1 {
			t.Fatal(pair, p.Campaigns)
		}
	}
	for _, bad := range []string{"", "unknown", "debian/../../../", "latest"} {
		if _, err := ReadPortfolio(bytes.NewReader(bytes.Replace(raw, []byte("debian-13"), []byte(bad), 1)), false, ""); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

func TestCampaignCorrelation(t *testing.T) {
	data := sample(t, "coordination")
	id := readSample(t, data, "").Campaigns[0].ID
	if len(id) != 64 {
		t.Fatal("no ID")
	}
	for _, name := range []string{"catalog-1", "debian-13", "linux/amd64", "generic", "catalog-api", "Upgrade catalog to 1.2"} {
		updated := bytes.ReplaceAll(data, []byte(name), []byte(name+"x"))
		if readSample(t, updated, "").Campaigns[0].ID == id {
			t.Fatal("reused key", name)
		}
	}
	if readSample(t, bytes.Replace(data, []byte("6.4"), []byte("6.5"), 1), "").Campaigns[0].ID != id {
		t.Fatal("lost reference")
	}
}

func TestSavedClaimConsequences(t *testing.T) {
	facts := &AdvisoryFacts{Reference: "review-1", Observed: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), CWE: "CWE-79", Fix: "mitigation", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}
	affected := Evidence{Disposition: "affected", Context: &RiskContext{Advisory: facts, Reachability: "reachable"}}
	unaffected := Evidence{Disposition: "not_affected", Rationale: "Vendor build excluded", Context: &RiskContext{Advisory: facts}}
	for _, tc := range []struct {
		name         string
		observations []Evidence
		expect       string
		conditions   bool
	}{
		{"documented condition", []Evidence{affected}, "affected with reported exposure evidence", true},
		{"no deployment proof", []Evidence{{}}, "potential", false},
		{"disputed", []Evidence{affected, unaffected}, "disputed", true},
		{"vendor claim", []Evidence{unaffected}, "reported fixed or unaffected", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := investigate(Instance{Evidence: tc.observations})
			if q.Applicability != tc.expect || q.Incident || q.Wild || q.Function || (q.Conditions != nil) != tc.conditions || q.Confidence == "signed disposition" {
				t.Fatal(q)
			}
			if tc.conditions && (!strings.Contains(q.Mechanism, "CWE-79") || q.Conditions.UserInteraction != "required" || !strings.Contains(q.Consequence, "If the reported conditions hold") || len(q.Options) != 1 || q.Options[0] != "mitigation") {
				t.Fatal(q)
			}
		})
	}
}
