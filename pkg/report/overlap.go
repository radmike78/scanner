package report

import (
	"maps"
	"slices"
	"strings"
)

// Counts refer to distinct reporting engines, even when a run ended early.
// AllReported is a subset, not a fourth bucket or a confidence measure.
type OverlapCounts struct {
	One           int `json:"one_engine"`
	Two           int `json:"two_engines"`
	More          int `json:"three_or_more_engines"`
	AllReported   int `json:"all_declared_reported"`
	Disagreements int `json:"instances_with_disagreements"`
}

type Overlap struct {
	Expected          int      `json:"expected_engines"`
	Complete          int      `json:"complete_engines"`
	CompleteReporting int      `json:"complete_reporting_engines"`
	AllReported       bool     `json:"all_declared_reported"`
	SharedLineages    []string `json:"shared_lineages,omitempty"`
	Disagreements     []string `json:"disagreements,omitempty"`
}

func (c *OverlapCounts) record(f Instance, runs map[string]run) Overlap {
	o := Overlap{Expected: len(runs)}
	switch len(f.Engines) {
	case 1:
		c.One++
	case 2:
		c.Two++
	default:
		c.More++
	}
	for _, r := range runs {
		if r.Status == "complete" {
			o.Complete++
		}
	}
	lineages := map[string]int{}
	for _, engine := range f.Engines {
		r := runs[engine]
		if r.Status == "complete" {
			o.CompleteReporting++
		}
		if r.Lineage != "" {
			lineages[r.Lineage]++
		}
	}
	for _, name := range slices.Sorted(maps.Keys(lineages)) {
		if lineages[name] > 1 {
			o.SharedLineages = append(o.SharedLineages, name)
		}
	}
	if o.Expected >= 2 && o.CompleteReporting == o.Expected {
		o.AllReported = true
		c.AllReported++
	}
	// Silence, suppression and an investigation are not contrary claims.
	severities, priorities := map[string]bool{}, map[string]bool{}
	var affected, negative bool
	for _, e := range f.Evidence {
		switch e.Disposition {
		case "affected":
			affected = true
		case "fixed", "not_affected":
			negative = true
		}
		if e.Severity != "" && !strings.EqualFold(e.Severity, "unknown") {
			severities[strings.ToLower(e.Severity)] = true
		}
		if e.Priority != "" {
			priorities[e.Priority] = true
		}
	}
	if affected && negative {
		o.Disagreements = append(o.Disagreements, "affectedness")
	}
	if len(severities) > 1 {
		o.Disagreements = append(o.Disagreements, "severity")
	}
	if len(priorities) > 1 {
		o.Disagreements = append(o.Disagreements, "priority")
	}
	if f.Conflict {
		o.Disagreements = append(o.Disagreements, "proposal")
	}
	_, conflicts := describe(f.Evidence)
	o.Disagreements = append(o.Disagreements, conflicts...)
	if len(o.Disagreements) > 0 {
		c.Disagreements++
	}
	return o
}
