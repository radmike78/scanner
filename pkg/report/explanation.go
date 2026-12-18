package report

import (
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
)

var vendorVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+:~_-]{0,127}$`)

// Explanation is derived on read. The only workload assertions come from
// ApplyWorkload. Free-form imported text stays in the observation view.
type Explanation struct {
	Summary       string            `json:"summary"`
	Term          string            `json:"term,omitempty"`
	Application   string            `json:"application"`
	Reason        string            `json:"reason"`
	Investigation string            `json:"investigation"`
	Repair        string            `json:"repair"`
	Delay         string            `json:"delay"`
	Next          string            `json:"next"`
	Source        string            `json:"source,omitempty"`
	Conditions    *brief.Conditions `json:"conditions,omitempty"`
	Limit         string            `json:"limit,omitempty"`
}

func differentVectors(f *Instance, r Record) bool {
	// CVSS 3 and 4 have different semantics. Compare like with like.
	seen := map[string]string{}
	differs := func(v string) bool {
		if v == "" {
			return false
		}
		version, _, _ := strings.Cut(v, "/")
		if old := seen[version]; old != "" && old != v {
			return true
		}
		seen[version] = v
		return false
	}
	for _, v := range r.Vectors {
		if differs(v) {
			return true
		}
	}
	for _, e := range f.Evidence {
		if c := e.Context; c != nil && c.Advisory != nil && differs(c.Advisory.Vector) {
			return true
		}
	}
	return false
}

func explainResponse(f *Instance, w *WorkloadEvidence, rec Record, current, stale, conflict bool) Explanation {
	out, q := f.Response, f.Intelligence
	r := out.Review
	x := Explanation{Investigation: f.Risk.Level, Repair: "Hold for applicability review",
		Application: "No current workload review establishes whether this application uses the affected feature. Keep access limited to required users while validating the build.",
		Delay:       "Waiting leaves the reported risk unresolved. Check exposure and assign a review date before the next change window.",
		Next:        "Prefer a supported update on the current release to limit changes to other software. Test the rebuilt artifact and retain the original for recovery."}
	if researchID.MatchString(f.Advisory) {
		x.Source = "https://www.cve.org/CVERecord?id=" + f.Advisory
	}
	if !current {
		x.Limit = "No current approved public record matched this identifier."
	}
	scenario := brief.Historical(f.Advisory)
	x.Term = scenario.Term
	if scenario.Condition == "" {
		var classes []string
		for _, e := range f.Evidence {
			if c := e.Context; c != nil && c.Advisory != nil && c.Advisory.CWE != "" && !slices.Contains(classes, c.Advisory.CWE) {
				classes = append(classes, c.Advisory.CWE)
			}
		}
		if len(classes) == 0 {
			classes = rec.CWEs
		}
		if len(classes) == 1 {
			switch classes[0] {
			case "CWE-287", "CWE-306", "CWE-288":
				x.Term = "Authentication bypass"
			case "CWE-285", "CWE-862", "CWE-863":
				x.Term = "Authorization bypass"
			case "CWE-200", "CWE-125":
				x.Term = "Information disclosure"
			case "CWE-400", "CWE-770":
				x.Term = "Denial of service"
			}
		}
	}
	problem := scenario.Condition
	if problem == "" {
		problem = q.Consequence
		if q.Mechanism == "No recognized weakness class was supplied." && len(rec.CWEs) == 1 {
			if _, effect := brief.ClassEffect(rec.CWEs[0]); effect != "" {
				problem = "If this weakness applies, someone could " + effect + "."
			}
		}
	}
	c := q.Conditions
	if !conflict && c == nil && len(rec.Vectors) == 1 {
		parsed, ok := brief.ParseConditions(rec.Vectors[0])
		if ok {
			if parsed.Version == "4.0" && strings.Contains(parsed.Vector, "/AC:L/") {
				parsed.Complexity = "low"
			}
			c = &parsed
		}
	}
	if conflict {
		c = nil
		x.Limit = "Different severity vectors describe different conditions. Confirm the vendor scope."
	}
	x.Conditions = c
	if x.Term == "" && c != nil {
		if c.Availability != "none" && c.Confidentiality == "none" && c.Integrity == "none" {
			x.Term = "Denial of service"
		}
		if c.Confidentiality != "none" && c.Availability == "none" && c.Integrity == "none" {
			x.Term = "Information disclosure"
		}
	}
	if scenario.Condition == "" && q.Mechanism == "No recognized weakness class was supplied." && problem == q.Consequence {
		problem = "A scanner flagged this installed component. Confirm what the affected code can do before estimating damage."
		if c != nil {
			var effects []string
			if c.Confidentiality != "none" {
				effects = append(effects, "expose private information")
			}
			if c.Integrity != "none" {
				effects = append(effects, "change trusted information")
			}
			if c.Availability != "none" {
				effects = append(effects, "interrupt service")
			}
			if len(effects) > 0 {
				problem = "Under the reported conditions this flaw could " + strings.Join(effects, " or ") + "."
			}
		}
	}
	if w != nil {
		name := w.Application
		if w.Purpose != "" {
			name += " (" + w.Purpose + ")"
		}
		x.Application = "The signed review links " + name + " to this image."
		if r != nil && (r.Status == "fixed" || r.Status == "not_affected") {
			x.Application += " Review the scoped exception to the general advisory before assuming exposure."
		} else {
			if w.Exposure == asset.ExposureInternet {
				x.Application += " People outside the organization can reach the service. Confirm whether they can reach this feature."
			}
			if r != nil && r.Function == "observed" {
				x.Application += " The reviewer observed the affected function in use."
			}
			if w.Reads != "" && c != nil && c.Confidentiality != "none" {
				x.Application += " If the flaw exposes data the service reads, " + w.Reads + " could become visible."
			}
			if w.Writes != "" && c != nil && c.Integrity != "none" {
				x.Application += " If the affected operation can use the service’s write access, " + w.Writes + " could be altered."
			}
			if w.Credentials && c != nil && c.Confidentiality != "none" {
				x.Application += " Check whether the affected path can also read the service’s credentials."
			}
			if len(w.Dependents) > 0 && c != nil && c.Availability != "none" {
				x.Application += " An interruption could delay requests from " + w.Dependents[0] + "."
			}
		}
	}
	exploited := q.Wild || rec.Listed || !rec.Active.IsZero()
	switch {
	case q.Incident:
		x.Reason = "A local incident was reported or suspected. Patching alone cannot contain an ongoing incident."
	case stale:
		x.Reason = "The observation is historical. Recheck this build and its deployment before relying on the assessment."
	case out.Direction == "Independently reviewed non-applicability":
		x.Reason = "The scoped review excludes this exact build. A different build or configuration needs its own review."
	case out.Direction == "Monitor and reassess":
		x.Reason = "The assessment has a reviewed disposition. Check its scope and expiry before relying on it."
	case exploited:
		x.Reason = "Exploitation has been reported in the wild. Other installations have been targeted, so confirm local exposure promptly."
	case r != nil && r.Function == "observed" && w != nil && w.Exposure == asset.ExposureInternet:
		x.Reason = "The public service uses the affected function. Confirm whether outside requests reach it and limit access during review."
	case conflict || f.Conflict || q.Confidence == "conflicting":
		x.Reason = "Sources disagree. Acting on the wrong version could leave the issue open or interrupt service."
	case w != nil && (w.Business == "critical" || w.Business == "high"):
		x.Reason = "The workload owner depends on this business function. Confirm its exposure and prepare a tested recovery path early."
	case w != nil && w.Exposure == asset.ExposureInternet:
		x.Reason = "The service accepts external traffic. Determine whether the affected feature processes that traffic before scheduling a change."
	case f.Risk.Level == "Urgent" || f.Risk.Level == "High":
		x.Reason = "Early review gives the team time to limit exposure and test recovery if this build is affected. Local exploitability remains unconfirmed."
		if c != nil {
			var harm []string
			if c.Confidentiality == "high" {
				harm = append(harm, "disclose protected information")
			}
			if c.Integrity == "high" {
				harm = append(harm, "change trusted data")
			}
			if c.Availability == "high" {
				harm = append(harm, "interrupt essential operations")
			}
			if len(harm) > 0 {
				x.Reason = "Prioritize the exposure check because the published conditions could allow someone to " + strings.Join(harm, " or ") + "."
				if c.AttackVector == "network" && c.PrivilegesRequired == "none" {
					x.Reason += " The assessment assumes a network path without prior permissions. It does not establish public access here."
				}
			}
		}
	default:
		x.Reason = "The evidence does not establish immediate danger here. Check the affected version and conditions before scheduling work."
	}
	response := "Confirm whether this build is affected and review temporary protections."
	switch out.Direction {
	case "Urgent investigation":
		response = "Investigate now and reduce exposure while checking the evidence."
		x.Delay = "Do not wait for a patch to investigate. An exposed service may remain at risk throughout the delay."
	case "Urgent remediation":
		x.Repair = "Immediate remediation"
		response = "Start an expedited, independently tested repair now."
		x.Delay = "A delay prolongs exposure on a reviewed affected build. Restrict access while testing the repair."
	case "Accelerated remediation":
		x.Repair = "Accelerated remediation"
		response = "Bring the change window forward and test a supported repair."
	case "Scheduled remediation review":
		x.Repair = "Scheduled remediation review"
		response = "Confirm applicability and use a planned window if exposure and policy allow."
	case "Independently reviewed non-applicability", "Monitor and reassess":
		x.Repair = out.Direction
		x.Next = "Track the signed scope and reopen review if the build, evidence or controls change."
		response = x.Next
		x.Delay = "The conclusion can stop applying after a change or at expiry. Schedule reassessment before relying on it further."
	}
	if q.Incident {
		x.Next = q.Next
		response = "Preserve evidence and involve incident responders now."
	} else if out.Hold != "" && x.Repair != out.Direction {
		x.Next = out.Hold + " " + x.Next
	} else if r != nil && r.Target != "" && out.Hold == "" {
		x.Next = "Check the reviewer’s vendor target " + r.Target + " against the change plan for " + r.Package.Distribution + " " + r.Package.Stream + ". Test it on a copy before approval."
	} else if slices.Contains(q.Options, "vendor_backport") && out.Hold == "" {
		x.Next = "Check the vendor’s security repair for the current release first. It may fix the flaw without changing application interfaces."
	}
	if r != nil && r.Test != "" && r.Status == "mitigated" {
		x.Delay = "The tested protection may stop working when the configuration changes. Retest it before expiry and keep the underlying vulnerability open."
	}
	if exploited && !q.Incident && x.Repair != out.Direction && !strings.Contains(x.Reason, "wild") {
		x.Reason += " Exploitation has also been reported elsewhere."
	}
	if !q.Incident && !stale && r == nil {
		if m := out.PackageMatch; m != nil && m.State == "listed affected" && m.Boundary != "" && !f.Conflict && !conflict && (f.Proposal == "" || m.Boundary == f.Proposal) {
			x.Next = "The reviewed upstream advisory lists " + m.Name + " " + m.Version + " as affected. Its first fixed boundary is " + m.Boundary + ". Test a supported release covering this and later advisories. Preserve the application version if compatible. Independent reassessment is still required."
			x.Reason += " The advisory matches the observed package and version. Runtime use remains unverified."
		}
		if f.Advisory == "CVE-2024-39689" {
			if !exploited && out.PackageMatch != nil && out.PackageMatch.Name == "certifi" && out.Applicability != "Disputed" {
				x.Reason = "The installed certifi release appears in the affected list. If this application uses that list for secure connections, it could trust the wrong destination. Prioritize clients that send credentials or sensitive data. The active trust list remains unconfirmed."
			}
			x.Delay = "If a client uses this trust list, it could continue accepting an untrustworthy connection and send private data to the wrong destination."
			out.Defenses = append([]string{"Keep certificate checks enabled. Limit outgoing connections to required destinations and test trusted and rejected certificates after rebuilding."}, out.Defenses...)
		}
	}
	if x.Term != "" && scenario.Condition == "" {
		for _, term := range brief.Glossary() {
			if term.Term == x.Term {
				problem = "If the reported weakness applies, this is one potential consequence. " + term.Meaning
				break
			}
		}
	}
	x.Summary = problem + " " + response
	return x
}
