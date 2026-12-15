package report

import (
	"regexp"
	"slices"
	"strings"

	"time"

	"github.com/radmike78/scanner/pkg/brief"
)

// AdvisoryFacts are scoped to one observation. A reported incident must
// be investigated even when the underlying finding is later disputed.
type AdvisoryFacts struct {
	Reference string    `json:"evidence_ref"`
	Observed  time.Time `json:"observed_at"`
	CWE       string    `json:"cwe,omitempty"`
	Vector    string    `json:"cvss_vector,omitempty"`
	Maturity  string    `json:"maturity,omitempty"`
	Function  string    `json:"function_use,omitempty"`
	Incident  string    `json:"incident,omitempty"`
	Control   string    `json:"control,omitempty"`
	Fix       string    `json:"fix_path,omitempty"`
}

var cwePattern = regexp.MustCompile(`^CWE-[1-9][0-9]{0,6}$`)

// Limit explanations to complete base vectors in canonical metric order.
// Additional temporal or environmental metrics need a separate parser.
var baseVector = regexp.MustCompile(`^CVSS:(3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]|4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN])$`)

func (a *AdvisoryFacts) valid(at time.Time) bool {
	if a == nil {
		return true
	}
	if !label(a.Reference) || a.Observed.IsZero() || a.Observed.After(at) || a.CWE != "" && !cwePattern.MatchString(a.CWE) || a.Control != "" && !label(a.Control) {
		return false
	}
	if a.Vector != "" && !baseVector.MatchString(a.Vector) {
		return false
	}
	return slices.Contains([]string{"", "unknown", "proof_of_concept", "functional", "in_the_wild"}, a.Maturity) &&
		slices.Contains([]string{"", "observed", "not_observed"}, a.Function) && slices.Contains([]string{"", "suspected", "reported"}, a.Incident) &&
		slices.Contains([]string{"", "vendor_patch", "vendor_backport", "upgrade", "mitigation", "unsupported"}, a.Fix)
}

type Intelligence struct {
	Applicability string            `json:"applicability"`
	Confidence    string            `json:"confidence"`
	Wild          bool              `json:"exploitation_reported"`
	Incident      bool              `json:"incident_review"`
	Function      bool              `json:"function_use_reported"`
	Reachable     bool              `json:"reachability_reported"`
	Mechanism     string            `json:"mechanism"`
	Consequence   string            `json:"consequence"`
	Conditions    *brief.Conditions `json:"conditions,omitempty"`
	Options       []string          `json:"reported_options,omitempty"`
	Next          string            `json:"next_step"`
	Verification  string            `json:"verification"`
}

func investigate(f Instance) Intelligence {
	q := Intelligence{Applicability: "unknown", Confidence: "limited", Mechanism: "No recognized weakness class was supplied.", Consequence: "Potential impact depends on affected code, access and workload permissions.", Next: "Confirm the installed build and vendor applicability. Review temporary exposure controls while a supported fix is unavailable.", Verification: "Compare independent assessments of the exact before and after builds with current feeds. Require matching coverage, functional checks and tested recovery."}
	var positive, negative, conditional, unreachable bool
	classes, vectors := map[string]bool{}, map[string]bool{}
	for _, e := range f.Evidence {
		positive = positive || e.Disposition == "affected"
		negative = negative || e.Disposition == "fixed" || e.Disposition == "not_affected"
		c := e.Context
		if c == nil {
			continue
		}
		q.Wild = q.Wild || c.KEV == "listed"
		q.Reachable = q.Reachable || c.Reachability == "reachable"
		unreachable = unreachable || c.Reachability == "unreachable"
		conditional = conditional || e.Disposition == "affected" && c.Reachability == "reachable"
		a := c.Advisory
		if a == nil {
			continue
		}
		q.Wild = q.Wild || a.Maturity == "in_the_wild"
		q.Incident = q.Incident || a.Incident != ""
		q.Function = q.Function || a.Function == "observed"
		// Never infer environment-specific applicability from different sources.
		conditional = conditional || e.Disposition == "affected" && a.Function == "observed"
		if a.CWE != "" {
			classes[a.CWE] = true
		}
		if a.Vector != "" {
			vectors[a.Vector] = true
		}
		if a.Fix != "" && !slices.Contains(q.Options, a.Fix) {
			q.Options = append(q.Options, a.Fix)
		}
	}
	slices.Sort(q.Options)
	if len(classes) == 1 {
		for c := range classes {
			if name, effect := brief.ClassEffect(c); name != "" {
				q.Mechanism = c + " · " + name
				q.Consequence = "If the reported conditions hold, an attacker could " + effect + "."
			}
		}
	} else if len(classes) > 1 {
		q.Mechanism = "Multiple weakness classes reported. Check each observation."
	}
	if len(vectors) == 1 {
		for v := range vectors {
			if c, ok := brief.ParseConditions(v); ok {
				// Keep attack requirements separate from the reported v4 complexity.
				if c.Version == "4.0" && strings.Contains(v, "/AC:L/") {
					c.Complexity = "low"
				}
				q.Conditions = &c
			}
		}
	}
	switch {
	case f.Decision != nil && f.Decision.Verdict == "false_positive":
		q.Applicability = "reviewed false positive"
		q.Confidence = "signed disposition"
		q.Next = "Reassess when the evidence or review expires."
	case positive && negative || unreachable && (q.Function || q.Reachable):
		q.Applicability = "disputed"
	case negative:
		q.Applicability = "reported fixed or unaffected"
	case unreachable:
		q.Applicability = "reported unreachable"
	case conditional:
		q.Applicability = "affected with reported exposure evidence"
	case positive:
		q.Applicability = "reported affected"
	case len(f.Evidence) > 0:
		q.Applicability = "potential"
	}
	if f.Decision == nil {
		if len(f.Overlap.Disagreements) > 0 || len(classes) > 1 || len(vectors) > 1 || q.Applicability == "disputed" {
			q.Confidence = "conflicting"
			q.Next = "Resolve the conflicting evidence before choosing a repair."
		} else if f.Overlap.Expected > 0 && f.Overlap.Complete == f.Overlap.Expected {
			q.Confidence = "reported"
			if f.Proposal != "" {
				q.Next = "Confirm vendor support, dependencies and rollback. Test the proposal on an isolated copy."
			}
		}
	}
	if q.Incident {
		q.Next = "Initiate incident response. Preserve evidence, assess containment and investigate affected identities before recovery."
	}
	return q
}
