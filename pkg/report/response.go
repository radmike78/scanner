package report

import (
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/prioritize"
)

// Response is a read-time interpretation. It cannot write a disposition,
// change scanner evidence, or authorize a campaign.
type Response struct {
	Replacement   *ReplacementCheck  `json:"replacement_check,omitempty"`
	Correction    *Correction        `json:"correction,omitempty"`
	PackageMatch  *PackageAssessment `json:"package_match,omitempty"`
	Explanation   Explanation        `json:"explanation"`
	Direction     string             `json:"direction"`
	Applicability string             `json:"applicability"`
	Review        *FindingReview     `json:"review,omitempty"`
	Effects       []string           `json:"effects,omitempty"`
	Defenses      []string           `json:"recommendations"`
	Action        string             `json:"action"`
	Hold          string             `json:"hold,omitempty"`
	Freshness     string             `json:"freshness"`
}

// ExplainAt is for a newly replayed report without an authorized workload.
// Keep unknown context visible even when a proof is absent or rejected.
func (p *Portfolio) ExplainAt(now time.Time) {
	if p.Workload != nil {
		return
	}
	for i := range p.Findings {
		p.explain(i, nil, now)
	}
	p.buildCampaigns()
}

func (p *Portfolio) explain(i int, r *FindingReview, now time.Time) {
	f := &p.Findings[i]
	if p.Glossary == nil {
		p.Glossary = brief.Glossary()
	}
	rec, current := p.researchFor(f, now)
	q := f.Intelligence
	w := p.Workload
	out := &Response{Review: r, Applicability: q.Applicability, Freshness: "Feed currency unverified", Action: q.Next}
	f.Response = out
	stale := p.workerUntil != nil && !now.Before(*p.workerUntil) || now.Before(p.Captured) || !now.Before(p.Captured.Add(24*time.Hour))
	public, elevated, access := false, false, false
	for _, e := range f.Evidence {
		if c := e.Context; c != nil {
			public = public || c.Exposure == "public"
			elevated = elevated || c.Privileges == "elevated" || c.Privileges == "privileged"
			if a := c.Advisory; a != nil {
				class, _ := brief.Classify([]string{a.CWE})
				access = access || class == brief.ClassAuthBypass || class == brief.ClassAuthorization
				stale = stale || !now.Before(a.Observed.Add(24*time.Hour))
			}
		}
	}
	if w != nil {
		public = public || w.Exposure == asset.ExposureInternet
		elevated = elevated || w.HostAccess || w.Privileges == "privileged" || w.Privileges == "elevated"
		contextualRank(f, w, r)
	}
	if stale {
		out.Freshness = "Historical evidence · refresh before acting"
	}
	if r != nil {
		out.Applicability = map[string]string{"affected": "Reviewer verified applicability", "fixed": "Reviewed fixed build", "not_affected": "Independently reviewed non-applicability", "mitigated": "Mitigated · residual risk", "disputed": "Disputed", "unknown": "Unknown"}[r.Status]
	}
	uncertain := stale || f.Overlap.Expected == 0 || f.Overlap.Complete < f.Overlap.Expected || q.Confidence == "conflicting" || f.Conflict || q.Applicability == "disputed"
	if r != nil && r.Status == "affected" && slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Disposition == "fixed" || e.Disposition == "not_affected" }) {
		uncertain = true
		out.Applicability = "Disputed"
	}
	out.PackageMatch = rec.assess(f.Package, r)
	if r == nil && !stale && p.workerUntil != nil {
		out.PackageMatch = rec.observedPackage(f)
	}
	packageHold := ""
	if m := out.PackageMatch; m != nil {
		switch {
		case m.State == "unconfirmed range":
			packageHold = "The published package ranges do not agree. Check the affected release branch."
		case r != nil && r.Support != nil && m.Boundary != "" && match.Compare(r.Package.Ecosystem, r.Target, m.Boundary) < 0:
			packageHold = "The reviewed replacement precedes the published fix boundary. Reconcile the source version and release branch."
		case m.Boundary != "" && f.Proposal != "" && m.Boundary != f.Proposal && (r == nil || r.Support == nil || f.Proposal != r.Target):
			packageHold = "The proposed version differs from the published boundary. Review the release branch and compatibility before choosing a target."
		case r != nil && (m.State == "listed affected" && (r.Status == "fixed" || r.Status == "not_affected") || m.State != "listed affected" && r.Status == "affected"):
			packageHold = "The signed applicability review and package boundary need reconciliation."
		case m.State == "later build requires verification":
			packageHold = "A later source version alone cannot verify this build."
		}
		if packageHold != "" {
			out.Applicability = "Disputed"
			uncertain = true
		}
	}
	if !stale {
		out.Replacement = p.replacement(f, now)
		if check := out.Replacement; check != nil && len(check.Conflicts) > 0 {
			uncertain = true
			packageHold = "Do not use " + check.Version + ". A version list or corroborated affected range conflicts with this proposal under " + check.Conflicts[0] + ". Keep protections in place while selecting a compatible release that addresses all advisories."
		}
	}
	conflict := differentVectors(f, rec)
	uncertain = uncertain || conflict
	switch {
	case q.Incident:
		out.Hold = "Coordinate incident response before any change."
	case slices.Contains(q.Options, "unsupported") && r != nil && r.Support != nil:
		out.Hold = "Resolve conflicting support evidence before selecting a replacement."
	case r != nil && r.Support != nil && !now.Before(r.Support.Until):
		out.Hold = "Vendor support evidence expired. Refresh the signed review before a change."
	case r != nil && r.Support != nil && f.Proposal != "" && f.Proposal != r.Target && (out.PackageMatch == nil || out.PackageMatch.Boundary != f.Proposal):
		out.Hold = "Reconcile the scanner proposal and reviewed vendor version before a change."
	case packageHold != "":
		out.Hold = packageHold
	case conflict:
		out.Hold = "Published and reported conditions vary. Confirm which advisory applies to this build."
	case stale:
		out.Hold = "This assessment has expired. Retain the finding and refresh the evidence for this exact image before selecting a change."
	case f.Overlap.Expected == 0 || f.Overlap.Complete < f.Overlap.Expected:
		out.Hold = "Scanner coverage is incomplete. Keep this finding open and repeat the missing checks on the same image digest before approving a repair."
	case uncertain:
		out.Hold = "Conflicting reports prevent a reliable choice of replacement. Keep temporary protections in place until the package and version evidence agree."
	case r != nil && r.Status != "affected":
		out.Hold = "Review the signed disposition and remaining risk before any change."
	case f.Proposal == "" && (r == nil || r.Support == nil):
		out.Hold = "No agreed repair. Keep temporary protections in place until a supported target is available."
	}
	switch {
	case q.Incident:
		out.Direction = "Urgent investigation"
	case !uncertain && r != nil && r.Status == "not_affected":
		out.Direction = "Independently reviewed non-applicability"
	case !uncertain && r != nil && r.Status == "fixed":
		out.Direction = "Monitor and reassess"
	case f.Risk.Level == "Urgent":
		out.Direction = "Urgent investigation"
		if r != nil && r.Status == "affected" && out.Hold == "" && (q.Wild || rec.Listed || !rec.Active.IsZero() || r.Function == "observed" && w != nil && w.Exposure == asset.ExposureInternet) {
			out.Direction = "Urgent remediation"
		}
	case uncertain || r != nil && (r.Status == "disputed" || r.Status == "unknown"):
		out.Direction = "Investigate applicability"
	case r != nil && r.Status == "mitigated" || f.Risk.Level == "Reviewed":
		out.Direction = "Monitor and reassess"
	case f.Risk.Level == "High" && r != nil && r.Status == "affected" && out.Hold == "":
		out.Direction = "Accelerated remediation"
	case f.Risk.Level == "High":
		out.Direction = "Investigate applicability"
	case f.Proposal != "":
		out.Direction = "Scheduled remediation review"
	default:
		out.Direction = "Investigate applicability"
	}
	if !q.Incident {
		switch {
		case out.Hold != "":
			out.Action = out.Hold
		case f.Proposal != "":
			out.Action = "Confirm vendor support for the reported proposal. Prefer a supported security backport that preserves the application release. Check dependency and API compatibility."
		}
	}
	if access {
		out.Effects = append(out.Effects, "The reported weakness could allow access outside the intended application role. Determine which operations enforce that role.")
		out.Defenses = append(out.Defenses, "Review authorization on each affected operation and test tenant and role boundaries (OWASP A01).")
	}
	if q.Conditions != nil {
		c := q.Conditions
		if c.Confidentiality != "none" {
			out.Effects = append(out.Effects, "Information disclosure could affect data readable by the service.")
		}
		if c.Integrity != "none" {
			out.Effects = append(out.Effects, "Modification could affect records writable by the service.")
		}
		if c.Availability != "none" {
			out.Effects = append(out.Effects, "Disruption could interrupt requests handled by the service.")
		}
		if c.PrivilegesRequired != "none" {
			out.Defenses = append(out.Defenses, "Check application authorization for the required privileges. Test denied and permitted requests (OWASP A01).")
		}
	}
	if w != nil {
		if w.Service != "" && len(out.Effects) > 0 {
			out.Effects = append(out.Effects, "Check these conditions against "+w.Service+" in "+w.Application+". Access to the affected code path still requires evidence.")
		}
		if w.Data != "" && q.Conditions != nil && q.Conditions.Confidentiality != "none" {
			out.Effects = append(out.Effects, "Review "+w.Data+" data paths. Classification alone does not establish access.")
		}
		if len(w.Dependents) > 0 && q.Conditions != nil && q.Conditions.Availability != "none" {
			out.Effects = append(out.Effects, "Check timeout and failover behavior for dependent services: "+strings.Join(w.Dependents, ", ")+".")
		}
		if len(w.Permissions) > 0 {
			out.Effects = append(out.Effects, "If the affected process can use its service identity, review the listed grants. Token access and cross-service effects require separate evidence.")
		}
	}
	if public {
		if q.Conditions != nil && q.Conditions.AttackVector == "network" {
			out.Defenses = append(out.Defenses, "Review ingress and application logs for unexpected requests to the affected service (MITRE ATT&CK T1190 monitoring context only).")
		}
		out.Defenses = append(out.Defenses, "Check public routes and restrict unnecessary ingress. Verify NetworkPolicy enforcement and required client access (Kubernetes Network Policies).")
	}
	if elevated {
		out.Defenses = append(out.Defenses, defenseRule("KR-K8S-1"), defenseRule("KR-K8S-7"))
	}
	if w != nil {
		if w.Ingress == "unselected" && public {
			out.Defenses = append(out.Defenses, "No inbound policy selected this workload at review. Permit required callers only and test that unrelated clients are denied.")
		}
		if w.Egress == "unselected" && (w.Credentials || w.SecretMount || w.Storage != "") {
			out.Defenses = append(out.Defenses, "No outbound policy selected this workload at review. Limit destinations so the service can reach its dependencies without sending sensitive data elsewhere.")
		}
		if w.Seccomp == "unconfined" || len(w.AddedCapabilities) > 0 || w.SELinux == "disabled" || w.SELinux == "permissive" {
			out.Defenses = append(out.Defenses, "Test a restricted system call profile, enforced access rules and removal of extra permissions in a copy. These can limit what the process does if compromised.")
		}
	}
	if w != nil && w.Account != "" {
		out.Defenses = append(out.Defenses, defenseRule("KR-K8S-5"))
	}
	if r != nil && r.Dependency != "" {
		out.Defenses = append(out.Defenses, "Trace the "+r.Dependency+" dependency through its consumers. Test removing it only if unused.")
	}
	if f.Proposal == "" || q.Wild || rec.Listed || !rec.Active.IsZero() {
		out.Defenses = append(out.Defenses, "Check vendor-approved workarounds or feature restrictions. Test affected transactions and rehearse reversal.")
	}
	out.Defenses = append(out.Defenses, "Monitor relevant errors and access denials. Retest residual exposure when the release, workload or controls change.")
	out.Explanation = explainResponse(f, w, rec, current, stale, conflict)
	if out.Explanation.Term != "" {
		for _, effect := range p.Glossary {
			if effect.Term == out.Explanation.Term {
				out.Defenses = append([]string{effect.Protection}, out.Defenses...)
				break
			}
		}
	}
	out.Correction = p.correction(f, now, rec, stale)
}

var defenseCatalog = catalog()

func defenseRule(id string) string {
	for _, rule := range defenseCatalog {
		if rule.ID == id {
			return rule.ID + " · " + rule.Action + " " + rule.Impact + " " + rule.Source.Reference
		}
	}
	return "Review " + id + " in Best practices."
}

// Resolve one placement at a time. Only raise the existing report priority.
// Never combine the highest EPSS from one source with another source's CVSS.
func contextualRank(f *Instance, w *WorkloadEvidence, r *FindingReview) {
	placement := asset.Workload{UID: w.Pod, Cluster: w.Cluster, Namespace: w.Namespace, ServiceAccount: w.Account,
		Exposure: w.Exposure, Privileged: w.Privileges == "privileged"}
	graph := asset.Graph{Assets: []asset.Asset{{ID: f.Asset, Kind: asset.KindContainerImage},
		{ID: "pod/" + w.Pod, Kind: asset.KindRunningContainer, Parents: []string{f.Asset}, Workload: &placement}}}
	single := finding.Finding{Asset: f.Asset, RuleID: f.Advisory, Reachability: finding.ReachabilityUnobserved}
	target := prioritize.TargetFor(single, &graph)
	policy := prioritize.DefaultPolicy()
	policy.TrustVEX = false
	lane := policy.FastLane.Effective()
	if w.FastEPSS != nil {
		lane.EPSSThreshold = *w.FastEPSS
	}
	reasons := []string{}
	next := f.Risk.Level
	raise := func(level, why string) {
		if campaignPriority(level) < campaignPriority(next) {
			next = level
		}
		if !slices.Contains(reasons, why) {
			reasons = append(reasons, why)
		}
	}
	active := r != nil && r.Function == "observed"
	if active {
		single.Reachability = finding.ReachabilityExecuted
		raise("High", "The reviewer observed affected function use.")
	}
	broad := target.Privileged || w.Business == "critical" || w.HostAccess
	if broad || w.Business == "high" || w.Privileges == "elevated" {
		raise("High", "The signed placement reports elevated permissions, host access or high business impact.")
	}
	if target.Exposure == asset.ExposureInternet {
		raise("High", "The workload has a reviewed public route. Vulnerable path exposure still requires confirmation.")
		if broad && active {
			raise("Urgent", "Public exposure, observed function use and high impact coincide on this workload.")
		}
	}
	for _, e := range f.Evidence {
		candidate := single
		candidate.Severity = finding.Severity(strings.ToLower(e.Severity))
		if e.EPSS != nil {
			candidate.Threat.EPSS = *e.EPSS
		}
		if c := e.Context; c != nil {
			candidate.Threat.KEV = c.KEV == "listed"
			if c.CVSS != nil {
				candidate.Threat.CVSSBase = *c.CVSS
			}
		}
		if lane.HighEPSSExposed(candidate, target.Exposure) {
			raise("Urgent", "Reported EPSS meets the public workload fast-lane policy.")
		}
		if prioritize.Score(candidate, target, policy).Action == finding.ActionAct {
			raise("Urgent", "The existing prioritization policy calls for immediate review of "+e.Engine+" evidence on this placement.")
		}
	}
	if r != nil && r.Test != "" {
		reasons = append(reasons, "The tested control is scoped to this observation. It does not close the finding.")
	}
	f.Risk.Level = next
	f.Risk.Reasons = append(f.Risk.Reasons, reasons...)
}
