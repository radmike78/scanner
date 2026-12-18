package report

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// RiskContext is scoped to one engine observation. Omission conveys uncertainty.
type RiskContext struct {
	Advisory     *AdvisoryFacts `json:"advisory_evidence,omitempty"`
	CVSS         *float64       `json:"cvss,omitempty"`
	KEV          string         `json:"kev,omitempty"`
	Exposure     string         `json:"exposure,omitempty"`
	Reachability string         `json:"reachability,omitempty"`
	Runtime      string         `json:"runtime,omitempty"`
	Privileges   string         `json:"privileges,omitempty"`
	Business     string         `json:"business_impact,omitempty"`
	Blast        string         `json:"blast_radius,omitempty"`
	SSVC         string         `json:"ssvc,omitempty"`
}

func (r RiskContext) valid() bool {
	one := func(v string, allowed ...string) bool { return v == "" || slices.Contains(allowed, v) }
	return (r.CVSS == nil || (*r.CVSS >= 0 && *r.CVSS <= 10)) &&
		one(r.KEV, "listed", "not_listed") && one(r.Exposure, "public", "internal", "isolated") &&
		one(r.Reachability, "reachable", "unreachable") &&
		one(r.Runtime, "installed_only", "loaded", "executed", "network_exposed", "unobserved") &&
		one(r.Privileges, "standard", "elevated", "privileged") &&
		one(r.Business, "low", "moderate", "high", "critical") &&
		one(r.Blast, "local", "service", "cluster", "enterprise") &&
		one(r.SSVC, "track", "track_star", "attend", "act")
}

func (r RiskContext) factors() [9]string {
	cvss := ""
	if r.CVSS != nil {
		cvss = fmt.Sprint(*r.CVSS)
	}
	return [9]string{cvss, r.KEV, r.Exposure, r.Reachability, r.Runtime, r.Privileges, r.Business, r.Blast, r.SSVC}
}

var factorNames = [9]string{"CVSS", "KEV", "exposure", "reachability", "runtime", "privileges", "business impact", "blast radius", "SSVC"}

func describe(evidence []Evidence) (string, []string) {
	var values [9]map[string]bool
	for i := range values {
		values[i] = map[string]bool{}
	}
	for _, e := range evidence {
		if e.Context != nil {
			for i, v := range e.Context.factors() {
				if v != "" {
					values[i][v] = true
				}
			}
		}
	}
	var known, unknown, conflicts []string
	for i, m := range values {
		name := factorNames[i]
		if len(m) == 0 {
			unknown = append(unknown, name)
			continue
		}
		if len(m) > 1 {
			conflicts = append(conflicts, name)
		}
		// Cap repeated explanations even if every CVSS differs.
		if len(m) > 6 {
			known = append(known, name+" varies across observations")
			continue
		}
		known = append(known, name+" "+strings.ReplaceAll(strings.Join(slices.Sorted(maps.Keys(m)), " / "), "_", " "))
	}
	var parts []string
	if len(known) > 0 {
		parts = append(parts, "Reported "+strings.Join(known, ", ")+".")
	}
	if len(unknown) > 0 {
		parts = append(parts, "Unknown factors include "+strings.Join(unknown, ", ")+".")
	}
	return strings.Join(parts, " "), conflicts
}

func (r RiskContext) String() string {
	s, _ := describe([]Evidence{{Context: &r}})
	return s
}

type Priority struct {
	Level    string   `json:"level"`
	Severity string   `json:"severity"`
	Reasons  []string `json:"reasons"`
}

// A review order for incomplete evidence, never an execution or release decision.
func Rank(f Instance) Priority {
	p := Priority{Level: "Routine", Severity: "Unknown"}
	labels := []string{"Unknown", "Negligible", "Low", "Medium", "High", "Critical"}
	worst := 0
	var epss *float64
	urgent := false
	for _, e := range f.Evidence {
		for i, s := range labels {
			if strings.EqualFold(s, e.Severity) && i > worst {
				worst = i
			}
		}
		if e.EPSS != nil && (epss == nil || *epss < *e.EPSS) {
			epss = e.EPSS
		}
		if e.Priority == "act_now" || e.Priority == "act" {
			urgent = true
		}
	}
	p.Severity = labels[worst]
	for _, e := range f.Evidence {
		if e.Context != nil && e.Context.Advisory != nil && e.Context.Advisory.Incident != "" {
			p.Level = "Urgent"
			p.Reasons = []string{"Local compromise was reported or suspected. Escalate to incident response and preserve the evidence."}
			return p
		}
	}
	if f.Decision != nil && f.Decision.Verdict == "false_positive" {
		p.Level = "Reviewed"
		p.Reasons = []string{"Signed false-positive decision at export. " + f.Decision.Reason}
		return p
	}
	if worst == 0 {
		p.Level = "Review"
		p.Reasons = append(p.Reasons, "No recognized severity was supplied.")
	} else {
		p.Reasons = append(p.Reasons, "Highest reported severity is "+strings.ToLower(p.Severity)+".")
	}
	if epss != nil {
		p.Reasons = append(p.Reasons, fmt.Sprintf("Highest reported EPSS is %.2f%%.", 100*(*epss)))
	} else {
		p.Reasons = append(p.Reasons, "EPSS is unknown.")
	}
	if f.Overlap.Complete < f.Overlap.Expected {
		p.Level = "Review"
		p.Reasons = append(p.Reasons, "Coverage is incomplete. Check missing runs.")
	}
	if len(f.Overlap.Disagreements) > 0 {
		p.Level = "Review"
		topics := strings.Join(f.Overlap.Disagreements, ", ")
		p.Reasons = append(p.Reasons, "Resolve conflicting claims about "+strings.ReplaceAll(topics, "proposal", "the proposed fix")+".")
	}
	context, _ := describe(f.Evidence)
	p.Reasons = append(p.Reasons, context)
	// Never construct a compound escalation by combining different observations.
	high, immediate := map[string]bool{}, map[string]bool{}
	if len(f.WorkloadSignals) > 0 {
		high["workload concerns ("+strings.Join(f.WorkloadSignals, ", ")+")"] = true
		p.Reasons = append(p.Reasons, "Workload context does not prove vulnerable code is reachable.")
	}
	if worst >= 4 {
		high["high severity"] = true
	}
	if worst == 5 {
		immediate["critical severity"] = true
	}
	if epss != nil && *epss >= 0.1 {
		high["EPSS of at least 10%"] = true
	}
	if epss != nil && *epss >= 0.5 {
		immediate["EPSS of at least 50%"] = true
	}
	if urgent {
		immediate["an immediate source recommendation"] = true
	}
	for _, e := range f.Evidence {
		c := e.Context
		if c == nil {
			continue
		}
		active := c.Runtime == "executed" || c.Runtime == "network_exposed" || c.Reachability == "reachable"
		broad := c.Blast == "cluster" || c.Blast == "enterprise" || c.Business == "critical" || c.Privileges == "privileged"
		if a := c.Advisory; a != nil {
			if a.Maturity == "in_the_wild" {
				immediate["reported exploitation in the wild"] = true
			}
			if a.Function == "observed" {
				high["reported use of the affected function"] = true
			}
			if a.Maturity == "functional" {
				high["reported functional exploit maturity"] = true
			}
		}
		if c.KEV == "listed" {
			immediate["a known exploited vulnerability listing"] = true
		}
		if c.SSVC == "act" {
			immediate["an SSVC act decision"] = true
		}
		if c.CVSS != nil && *c.CVSS >= 9 {
			immediate["CVSS of at least 9"] = true
		}
		if c.Exposure == "public" && active && broad {
			immediate["public exposure with reachable or active code and high potential impact"] = true
		}
		if c.CVSS != nil && *c.CVSS >= 7 {
			high["CVSS of at least 7"] = true
		}
		if c.SSVC == "attend" {
			high["an SSVC attend decision"] = true
		}
		if active {
			high["reachable or active code"] = true
		}
		if c.Exposure == "public" {
			high["public exposure"] = true
		}
		if c.Business == "high" || c.Business == "critical" {
			high["high business impact"] = true
		}
		if c.Privileges == "elevated" || c.Privileges == "privileged" {
			high["elevated privileges"] = true
		}
		if c.Blast == "cluster" || c.Blast == "enterprise" {
			high["broad blast radius"] = true
		}
	}
	reasons := high
	if len(immediate) > 0 {
		p.Level = "Urgent"
		reasons = immediate
	} else if len(high) > 0 {
		p.Level = "High"
	}
	if len(reasons) > 0 {
		p.Reasons = append(p.Reasons, "Signals for early review include "+strings.Join(slices.Sorted(maps.Keys(reasons)), ", ")+". Confirm local exposure and impact before committing to a repair window.")
	}
	return p
}
