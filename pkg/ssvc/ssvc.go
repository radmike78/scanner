// Package ssvc makes CISA's Stakeholder-Specific Vulnerability Categorization
// decision for a finding.
//
// SSVC replaces "how severe is it" with "what should we do about it", from
// four questions: is it being exploited, can an attacker automate it, how
// much control does it give, and how much does the affected system matter.
// The answer is one of Track, Track*, Attend or Act. US federal agencies use
// this model; a plan that speaks it can be checked against their own process.
//
// The decision table below is CISA's, copied row for row from the CERT/CC
// SSVC repository (data/csv/cisa/cisa_coordinator_2_0_3.csv). It is not
// tuned: an organisation that wants different outcomes should change the
// table on purpose, not inherit Krino's opinion by accident.
//
// Every input carries where it came from. Three of them can come from CISA
// itself (its vulnrichment assessment in the CVE record); when they do not,
// Krino infers them from the CVSS vector and says so, and when nothing is
// known it takes the more cautious value and says that too.
package ssvc

import (
	"fmt"
	"strings"

	"github.com/radmike78/scanner/pkg/finding"
)

// Outcome is an SSVC decision.
type Outcome string

const (
	Track     Outcome = "track"
	TrackStar Outcome = "track*"
	Attend    Outcome = "attend"
	Act       Outcome = "act"
)

// Rank orders outcomes, most urgent highest.
func (o Outcome) Rank() int {
	switch o {
	case Act:
		return 4
	case Attend:
		return 3
	case TrackStar:
		return 2
	case Track:
		return 1
	}
	return 0
}

// Label is the outcome as CISA writes it.
func (o Outcome) Label() string {
	switch o {
	case Act:
		return "Act"
	case Attend:
		return "Attend"
	case TrackStar:
		return "Track*"
	case Track:
		return "Track"
	}
	return string(o)
}

// Meaning is CISA's own description of what the outcome asks for.
func (o Outcome) Meaning() string {
	switch o {
	case Act:
		return "remediate as soon as possible; leadership should be informed"
	case Attend:
		return "remediate sooner than standard update timelines"
	case TrackStar:
		return "remediate within standard update timelines, and watch closely for changes"
	case Track:
		return "remediate within standard update timelines"
	}
	return ""
}

// Input is one decision point's value and where it came from.
type Input struct {
	Value  string `json:"value"`
	Source string `json:"source"`
	// Assumed marks a value Krino had no evidence for and chose cautiously.
	Assumed bool `json:"assumed,omitempty"`
}

// Decision is the SSVC result with its inputs.
type Decision struct {
	Outcome         Outcome `json:"outcome"`
	Exploitation    Input   `json:"exploitation"`
	Automatable     Input   `json:"automatable"`
	TechnicalImpact Input   `json:"technical_impact"`
	MissionImpact   Input   `json:"mission_and_well_being"`
	// Table names the decision table used, for audit.
	Table string `json:"table"`
}

// TableName identifies the decision table.
const TableName = "CISA Coordinator v2.0.3 (CERT/CC SSVC)"

// table is keyed exploitation|automatable|technical impact|mission.
var table = map[string]Outcome{
	"none|no|partial|low": Track, "none|no|partial|medium": Track, "none|no|partial|high": Track,
	"none|no|total|low": Track, "none|no|total|medium": Track, "none|no|total|high": TrackStar,
	"none|yes|partial|low": Track, "none|yes|partial|medium": Track, "none|yes|partial|high": Attend,
	"none|yes|total|low": Track, "none|yes|total|medium": Track, "none|yes|total|high": Attend,
	"poc|no|partial|low": Track, "poc|no|partial|medium": Track, "poc|no|partial|high": TrackStar,
	"poc|no|total|low": Track, "poc|no|total|medium": TrackStar, "poc|no|total|high": Attend,
	"poc|yes|partial|low": Track, "poc|yes|partial|medium": Track, "poc|yes|partial|high": Attend,
	"poc|yes|total|low": Track, "poc|yes|total|medium": TrackStar, "poc|yes|total|high": Attend,
	"active|no|partial|low": Track, "active|no|partial|medium": Track, "active|no|partial|high": Attend,
	"active|no|total|low": Track, "active|no|total|medium": Attend, "active|no|total|high": Act,
	"active|yes|partial|low": Attend, "active|yes|partial|medium": Attend, "active|yes|partial|high": Act,
	"active|yes|total|low": Attend, "active|yes|total|medium": Act, "active|yes|total|high": Act,
}

// Lookup returns the outcome for four decision-point values.
func Lookup(exploitation, automatable, impact, mission string) (Outcome, error) {
	o, ok := table[exploitation+"|"+automatable+"|"+impact+"|"+mission]
	if !ok {
		return "", fmt.Errorf("no SSVC row for exploitation=%s automatable=%s technical impact=%s mission=%s",
			exploitation, automatable, impact, mission)
	}
	return o, nil
}

// Context is what the deployer knows that the vulnerability data does not.
type Context struct {
	// Mission is low, medium or high: how much the affected system matters
	// to the organisation's mission and to people's well-being. Only the
	// organisation can answer it.
	Mission string
	// MissionSource says where Mission came from (a workload label, a policy).
	MissionSource string
	// WeaknessTotal is set when the weakness class (code execution, a
	// backdoor, privilege escalation) gives total control by its nature.
	WeaknessTotal bool
	WeaknessClass string
}

// Decide makes the decision for one finding.
func Decide(f finding.Finding, c Context) Decision {
	d := Decision{Table: TableName}
	d.Exploitation = exploitation(f)
	d.Automatable = automatable(f)
	d.TechnicalImpact = technicalImpact(f, c)
	d.MissionImpact = mission(c)
	o, err := Lookup(d.Exploitation.Value, d.Automatable.Value, d.TechnicalImpact.Value, d.MissionImpact.Value)
	if err != nil {
		// Unreachable with normalised inputs; failing loud beats a silent Track.
		o = Act
		d.MissionImpact.Source += "; " + err.Error()
	}
	d.Outcome = o
	return d
}

// exploitation takes the strongest evidence any source gives. A CISA
// assessment that says "none" is older than a later KEV listing more often
// than not, so evidence of exploitation always wins over its absence.
func exploitation(f finding.Finding) Input {
	t := f.Threat
	v4 := vectorMap(t.CVSSv4Vector)
	switch {
	case f.Category == finding.CategorySupplyChain:
		return Input{Value: "active", Source: "malicious package: the package is the attack, and it runs wherever it is installed"}
	case t.KEV:
		return Input{Value: "active", Source: "listed in CISA's Known Exploited Vulnerabilities catalog"}
	case t.EUExploited:
		return Input{Value: "active", Source: "marked as exploited in the EU Vulnerability Database (" + t.EUVDID + ")"}
	case t.CISA != nil && t.CISA.Exploitation == "active":
		return Input{Value: "active", Source: cisaSource(t.CISA)}
	case v4["E"] == "A":
		return Input{Value: "active", Source: "CVSS v4 exploit maturity: attacked"}
	case t.CISA != nil && t.CISA.Exploitation == "poc":
		return Input{Value: "poc", Source: cisaSource(t.CISA)}
	case v4["E"] == "P":
		return Input{Value: "poc", Source: "CVSS v4 exploit maturity: proof of concept"}
	case len(t.ExploitRefs) > 0:
		return Input{Value: "poc", Source: "public exploit reference: " + t.ExploitRefs[0]}
	case t.CISA != nil && t.CISA.Exploitation == "none":
		return Input{Value: "none", Source: cisaSource(t.CISA)}
	}
	return Input{Value: "none", Source: "no exploitation or public exploit in the data Krino read (KEV, CVE record, advisory references)"}
}

func automatable(f finding.Finding) Input {
	t := f.Threat
	if f.Category == finding.CategorySupplyChain {
		return Input{Value: "yes", Source: "malicious package: it runs automatically on install or import"}
	}
	if t.CISA != nil && (t.CISA.Automatable == "yes" || t.CISA.Automatable == "no") {
		return Input{Value: t.CISA.Automatable, Source: cisaSource(t.CISA)}
	}
	if v4 := vectorMap(t.CVSSv4Vector); v4["AU"] == "Y" || v4["AU"] == "N" {
		return Input{Value: yesNo(v4["AU"] == "Y"), Source: "CVSS v4 supplemental metric Automatable"}
	}
	if m := vectorMap(t.CVSSVector); m["AV"] != "" {
		// CERT's guidance: steps one to four of the kill chain can be
		// automated when the flaw is reachable over the network with no
		// credentials, no user action and no special conditions.
		auto := m["AV"] == "N" && m["AC"] == "L" && m["PR"] == "N" && m["UI"] == "N"
		return Input{Value: yesNo(auto), Source: "inferred from CVSS " + attackSummary(m)}
	}
	if m := vectorMap(t.CVSSv4Vector); m["AV"] != "" {
		auto := m["AV"] == "N" && m["AC"] == "L" && m["AT"] == "N" && m["PR"] == "N" && m["UI"] == "N"
		return Input{Value: yesNo(auto), Source: "inferred from CVSS v4 " + attackSummary(m)}
	}
	return Input{Value: "yes", Source: "no CVSS vector or CISA assessment; assumed automatable", Assumed: true}
}

func technicalImpact(f finding.Finding, c Context) Input {
	t := f.Threat
	if t.CISA != nil && (t.CISA.TechnicalImpact == "total" || t.CISA.TechnicalImpact == "partial") {
		return Input{Value: t.CISA.TechnicalImpact, Source: cisaSource(t.CISA)}
	}
	if f.Category == finding.CategorySupplyChain {
		return Input{Value: "total", Source: "malicious package: the attacker's code runs with the program's full privileges"}
	}
	if c.WeaknessTotal {
		return Input{Value: "total", Source: "inferred from the weakness: " + c.WeaknessClass}
	}
	m := vectorMap(t.CVSSVector)
	if m["C"] == "" {
		if v4 := vectorMap(t.CVSSv4Vector); v4["VC"] != "" {
			m = map[string]string{"C": v4["VC"], "I": v4["VI"], "A": v4["VA"]}
		}
	}
	if m["C"] != "" {
		total := m["C"] == "H" && m["I"] == "H"
		return Input{Value: map[bool]string{true: "total", false: "partial"}[total],
			Source: fmt.Sprintf("inferred from CVSS impact (confidentiality %s, integrity %s, availability %s)",
				word(m["C"]), word(m["I"]), word(m["A"]))}
	}
	return Input{Value: "total", Source: "no CVSS vector or CISA assessment; assumed total", Assumed: true}
}

func mission(c Context) Input {
	switch strings.ToLower(c.Mission) {
	case "low", "medium", "high":
		return Input{Value: strings.ToLower(c.Mission), Source: c.MissionSource}
	}
	return Input{Value: "medium", Assumed: true,
		Source: "not set; assumed medium — label the workload krino.dev/mission=low|medium|high or pass --mission"}
}

func cisaSource(a *finding.SSVCAssessment) string {
	s := "CISA SSVC assessment in the CVE record"
	if !a.AssessedAt.IsZero() {
		s += " (" + a.AssessedAt.Format("2006-01-02") + ")"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func word(v string) string {
	switch v {
	case "H":
		return "high"
	case "L":
		return "low"
	case "N":
		return "none"
	}
	return "unknown"
}

func attackSummary(m map[string]string) string {
	av := map[string]string{"N": "network", "A": "adjacent network", "L": "local", "P": "physical"}[m["AV"]]
	return fmt.Sprintf("(attack vector %s, complexity %s, privileges %s, user interaction %s)",
		av, strings.ToLower(word(m["AC"])), strings.ToLower(word(m["PR"])), map[string]string{"N": "none", "R": "required", "P": "passive", "A": "active"}[m["UI"]])
}

// vectorMap splits a CVSS vector into its metrics.
func vectorMap(v string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(v, "/") {
		if k, val, ok := strings.Cut(part, ":"); ok && k != "CVSS" {
			m[strings.ToUpper(k)] = strings.ToUpper(val)
		}
	}
	return m
}
