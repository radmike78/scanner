package ssvc

import (
	"encoding/csv"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

// The table is checked row by row against CISA's published CSV, so a typo in
// one of the 36 rows cannot quietly turn an Act into a Track.
func TestTheTableIsCISAsTable(t *testing.T) {
	f, err := os.Open("testdata/cisa_coordinator_2_0_3.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 37 {
		t.Fatalf("csv has %d rows, want header + 36", len(rows))
	}
	for _, r := range rows[1:] {
		exp := r[1]
		if exp == "public poc" {
			exp = "poc"
		}
		got, err := Lookup(exp, r[2], r[3], r[4])
		if err != nil {
			t.Errorf("row %s: %v", r[0], err)
			continue
		}
		if string(got) != r[5] {
			t.Errorf("row %s (%s): got %s, CISA says %s", r[0], strings.Join(r[1:5], ","), got, r[5])
		}
	}
	if len(table) != 36 {
		t.Errorf("table has %d rows, want 36", len(table))
	}
}

func TestKEVBeatsAnOlderCISANone(t *testing.T) {
	f := finding.Finding{Threat: finding.Threat{KEV: true,
		CISA: &finding.SSVCAssessment{Exploitation: "none", Automatable: "yes", TechnicalImpact: "total", AssessedAt: time.Now()}}}
	d := Decide(f, Context{Mission: "high", MissionSource: "label"})
	if d.Exploitation.Value != "active" || d.Outcome != Act {
		t.Errorf("decision = %+v", d)
	}
}

func TestInferenceFromTheVectorIsLabelledAsInference(t *testing.T) {
	f := finding.Finding{Threat: finding.Threat{CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	d := Decide(f, Context{})
	if d.Automatable.Value != "yes" || !strings.HasPrefix(d.Automatable.Source, "inferred") {
		t.Errorf("automatable = %+v", d.Automatable)
	}
	if d.TechnicalImpact.Value != "total" || !strings.HasPrefix(d.TechnicalImpact.Source, "inferred") {
		t.Errorf("impact = %+v", d.TechnicalImpact)
	}
	if !d.MissionImpact.Assumed || d.MissionImpact.Value != "medium" {
		t.Errorf("mission = %+v: an unset mission must be visibly assumed", d.MissionImpact)
	}
	if d.Outcome != Track {
		t.Errorf("none/yes/total/medium = %s, want track", d.Outcome)
	}

	local := finding.Finding{Threat: finding.Threat{CVSSVector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}}
	if d := Decide(local, Context{}); d.Automatable.Value != "no" || d.TechnicalImpact.Value != "partial" {
		t.Errorf("local read flaw: %+v", d)
	}
}

func TestNoDataIsCautiousAndSaysSo(t *testing.T) {
	d := Decide(finding.Finding{}, Context{Mission: "high", MissionSource: "policy"})
	if !d.Automatable.Assumed || d.Automatable.Value != "yes" || !d.TechnicalImpact.Assumed || d.TechnicalImpact.Value != "total" {
		t.Errorf("decision = %+v", d)
	}
	if d.Outcome != Attend {
		t.Errorf("none/yes/total/high = %s, want attend", d.Outcome)
	}
}

func TestExploitEvidenceFromV4AndReferences(t *testing.T) {
	poc := finding.Finding{Threat: finding.Threat{ExploitRefs: []string{"https://www.exploit-db.com/exploits/1"}}}
	if d := Decide(poc, Context{}); d.Exploitation.Value != "poc" {
		t.Errorf("exploit reference: %+v", d.Exploitation)
	}
	att := finding.Finding{Threat: finding.Threat{CVSSv4Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/AU:Y"}}
	d := Decide(att, Context{Mission: "medium", MissionSource: "x"})
	if d.Exploitation.Value != "active" || d.Automatable.Value != "yes" || d.TechnicalImpact.Value != "total" || d.Outcome != Act {
		t.Errorf("v4 attacked: %+v", d)
	}
}

func TestTheEUDatabaseSayingExploitedIsActiveExploitation(t *testing.T) {
	f := finding.Finding{Threat: finding.Threat{EUExploited: true, EUVDID: "EUVD-2026-5002"}}
	d := Decide(f, Context{Mission: "high", MissionSource: "label"})
	if d.Exploitation.Value != "active" || !strings.Contains(d.Exploitation.Source, "EU Vulnerability Database (EUVD-2026-5002)") {
		t.Errorf("exploitation = %+v", d.Exploitation)
	}
}
