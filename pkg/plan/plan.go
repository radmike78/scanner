// Package plan turns findings into a plan of attack.
//
// A list of findings answers "what is wrong". A plan answers "what do we do,
// in what order, by when, and who does it". The unit here is therefore the
// action — one change that closes many findings — not the finding. Ninety
// vulnerabilities in one image are usually a handful of changes, and a team
// can schedule a handful of changes.
//
// The order comes from evidence, in this priority:
//
//  1. CISA's SSVC decision (Act, Attend, Track*, Track), which weighs whether
//     the flaw is being exploited, whether that can be automated, how much
//     control it gives, and how much the system matters.
//  2. Whether the action is already overdue.
//  3. Whether the flaw can be exploited here, from this deployment's facts.
//  4. The deadline, then how many findings the action closes, then how risky
//     the change is.
//
// Findings that cannot be exploited here (the vulnerable function is not in
// the program; the package is kernel code a container never runs) are not
// actions. They are listed with the reason, ready to publish as VEX, because
// a finding silently dropped is a finding someone will rediscover.
package plan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/owner"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/ssvc"
	"github.com/radmike78/scanner/pkg/urgent"
	"github.com/radmike78/scanner/pkg/verify"
)

// Policy is the plan's tunable half.
type Policy struct {
	// FastLane overrides the shared urgency policy. Nil selects the defaults.
	FastLane *urgent.Policy `json:"fast_lane,omitempty"`
	// Windows is how long each SSVC outcome has before its deadline.
	Windows map[ssvc.Outcome]time.Duration `json:"windows"`
	// InternetAct is the Act window for internet-facing assets, which is the
	// fast lane's window: the median time from disclosure to exploitation is
	// now measured in days, and for exposed systems in hours.
	InternetAct time.Duration `json:"internet_act"`
	// Mission is the default SSVC mission and well-being value.
	Mission string `json:"mission,omitempty"`
	// ConsolidateOS merges every distro-package upgrade on one image into a
	// single rebuild. In a container that is how distro fixes are taken.
	ConsolidateOS bool `json:"consolidate_os"`
}

// DefaultPolicy follows CISA's wording for each outcome: Act is "as soon as
// possible", Attend is "sooner than standard", Track is "standard".
func DefaultPolicy() Policy {
	return Policy{
		Windows: map[ssvc.Outcome]time.Duration{
			ssvc.Act:       72 * time.Hour,
			ssvc.Attend:    14 * 24 * time.Hour,
			ssvc.TrackStar: 45 * 24 * time.Hour,
			ssvc.Track:     90 * 24 * time.Hour,
		},
		InternetAct:   24 * time.Hour,
		ConsolidateOS: true,
	}
}

// Input is everything a plan is made from.
type Input struct {
	Findings   []finding.Finding
	Graph      *asset.Graph
	Candidates map[string]remediate.Candidate
	Owners     owner.Resolver
	Ledger     urgent.Ledger
	// Verified are fix-test results, keyed by EvidenceID.
	Verified map[string]*verify.Result
	Policy   Policy
	Now      time.Time
}

// Plan is the output.
type Plan struct {
	GeneratedAt time.Time  `json:"generated_at"`
	Assets      []string   `json:"assets"`
	Actions     []Action   `json:"actions"`
	NotAffected []Excluded `json:"not_affected,omitempty"`
	// Suppressed are findings policy or a vendor statement already set aside.
	Suppressed []Excluded             `json:"suppressed,omitempty"`
	Totals     Totals                 `json:"totals"`
	Briefs     map[string]brief.Brief `json:"briefs"`
	// Urgent names, by finding key, what needs dealing with now whatever its
	// SSVC outcome: a finding the fast lane picked or the score marked for
	// immediate action. The value is the reason, in words.
	Urgent map[string]string `json:"urgent,omitempty"`
	Gaps   []string          `json:"gaps,omitempty"`
	Policy Policy            `json:"policy"`
	// Agreement summarises how other scanners' reports compared, when any
	// were imported.
	Agreement []string `json:"scanner_agreement,omitempty"`
	// SupplyChain is what is known about where the images came from and
	// whether what they are built on is still supported.
	SupplyChain []string `json:"supply_chain,omitempty"`
}

// Totals summarise the plan for a report line or a dashboard.
type Totals struct {
	Findings    int            `json:"findings"`
	InPlan      int            `json:"in_plan"`
	NotAffected int            `json:"not_affected"`
	Suppressed  int            `json:"suppressed"`
	Actions     int            `json:"actions"`
	ByDecision  map[string]int `json:"actions_by_decision"`
	Overdue     int            `json:"overdue"`
	// TopThreeCloses is the share of in-plan findings the first three
	// actions close: the number that tells a manager whether the plan is
	// tractable.
	TopThreeCloses float64 `json:"top_three_closes"`
	// Unsupported counts platforms past the end of security support.
	Unsupported int `json:"unsupported_platforms"`
	// Malicious counts malicious-package findings.
	Malicious int `json:"malicious_packages"`
	// Unsigned counts images with no verified signature.
	Unsigned int `json:"unsigned_images"`
}

// Excluded is a finding that is not an action, with why.
type Excluded struct {
	Key           string `json:"key"`
	RuleID        string `json:"rule_id"`
	Package       string `json:"package,omitempty"`
	Justification string `json:"justification,omitempty"`
	Reason        string `json:"reason"`
	Source        string `json:"source,omitempty"`
}

// Action is one change that closes one or more findings.
type Action struct {
	Rank  int            `json:"rank"`
	Key   string         `json:"key"`
	Kind  remediate.Kind `json:"kind"`
	Title string         `json:"title"`
	// Steps spell out a consolidated action, one package per line.
	Steps []string `json:"steps,omitempty"`
	Asset string   `json:"asset"`

	Decision    ssvc.Outcome  `json:"decision"`
	Exploitable brief.Verdict `json:"exploitable_here"`
	// Lead is the finding that sets the action's priority; its brief is the
	// one a reader sees first.
	Lead     string   `json:"lead"`
	Findings []string `json:"findings"`
	CVEs     []string `json:"cves"`
	Closes   int      `json:"closes"`
	// Mix is how many of the closed findings fall in each SSVC outcome, so
	// "closes 51" can be read as "1 Act and 50 that ride along".
	Mix map[string]int `json:"mix"`

	// Scanners is how the engines that were compared saw the lead finding.
	Scanners string `json:"scanners,omitempty"`

	Why         string `json:"why"`
	Exploited   string `json:"exploited_anywhere"`
	Here        string `json:"exploitable_here_summary"`
	IfExploited string `json:"if_exploited"`

	Owner     owner.Assignment `json:"owner"`
	OpenedAt  time.Time        `json:"opened_at"`
	DueAt     time.Time        `json:"due_at"`
	DueReason string           `json:"due_reason"`
	Urgent    bool             `json:"urgent,omitempty"`
	Overdue   bool             `json:"overdue"`
	// Acknowledged is the fast-lane ledger state for the lead finding, if any.
	Acknowledged string `json:"acknowledged,omitempty"`

	// Risk is how likely the change is to break something, where a candidate
	// fix was recorded; unknown otherwise.
	Risk remediate.Risk `json:"change_risk"`
	// Tested is the fix-test verdict, or empty when it has not been tested.
	Tested     string `json:"tested,omitempty"`
	TestDetail string `json:"test_detail"`
}

// Build makes the plan.
func Build(in Input) *Plan {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	if in.Policy.Windows == nil {
		lane := in.Policy.FastLane
		in.Policy = DefaultPolicy()
		in.Policy.FastLane = lane
	}
	p := &Plan{GeneratedAt: in.Now, Briefs: map[string]brief.Brief{}, Policy: in.Policy}
	idx := map[string]*asset.Asset{}
	if in.Graph != nil {
		idx = in.Graph.ByID()
		for _, a := range in.Graph.Assets {
			p.Assets = append(p.Assets, a.Name)
			for _, g := range a.Gaps {
				p.Gaps = append(p.Gaps, a.Name+": "+g)
			}
		}
	}

	lane := urgent.Select(in.Findings, in.Graph, in.Ledger, in.Policy.FastLane.Effective(), in.Now)
	inLane := map[string]urgent.Entry{}
	for _, e := range lane.Entries {
		inLane[e.Key] = e
	}

	groups := map[string]*group{}
	var order []string
	for _, f := range in.Findings {
		p.Totals.Findings++
		if f.Suppressed() && f.VEX != nil && f.VEX.Status == finding.VEXNotAffected {
			p.NotAffected = append(p.NotAffected, Excluded{Key: f.Key(), RuleID: f.RuleID, Package: pkgName(f),
				Justification: f.VEX.Justification, Reason: orText(f.VEX.Statement, "the vendor states this build is not affected"),
				Source: orText(f.VEX.Source, "vendor VEX")})
			continue
		}
		if f.Suppressed() {
			p.Suppressed = append(p.Suppressed, Excluded{Key: f.Key(), RuleID: f.RuleID, Package: pkgName(f),
				Reason: strings.Join(f.Score.Reason, "; "), Source: f.Score.SuppressedBy})
			continue
		}
		b := brief.Build(f, in.Graph, brief.Options{Mission: in.Policy.Mission})
		p.Briefs[f.Key()] = b
		if b.NotAffected != nil {
			p.NotAffected = append(p.NotAffected, Excluded{Key: f.Key(), RuleID: f.RuleID, Package: pkgName(f),
				Justification: b.NotAffected.Justification, Reason: b.NotAffected.Statement, Source: b.NotAffected.Source})
			continue
		}
		p.Totals.InPlan++
		if e, ok := inLane[f.Key()]; ok {
			p.markUrgent(f.Key(), strings.Join(e.Reasons, "; "))
		} else if f.Score != nil && f.Score.Action == finding.ActionAct {
			p.markUrgent(f.Key(), "its combined risk score calls for immediate action")
		}
		a := idx[f.Asset]
		k, kind, title := actionFor(f, a, in.Candidates[f.Key()])
		gr, ok := groups[k]
		if !ok {
			gr = &group{key: k, kind: kind, title: title, asset: f.Asset}
			groups[k] = gr
			order = append(order, k)
		}
		gr.add(f, b)
	}

	if in.Policy.ConsolidateOS {
		order = consolidate(groups, order, idx, in.Candidates)
	}
	order = watchlist(groups, order, idx, inLane)

	for _, k := range order {
		gr := groups[k]
		if gr == nil {
			continue
		}
		p.Actions = append(p.Actions, gr.action(in, idx, inLane))
	}
	sortActions(p.Actions, in.Now)
	for i := range p.Actions {
		p.Actions[i].Rank = i + 1
	}

	p.SupplyChain = supplyChain(in, p)
	p.Totals.NotAffected = len(p.NotAffected)
	p.Totals.Suppressed = len(p.Suppressed)
	p.Totals.Actions = len(p.Actions)
	p.Totals.ByDecision = map[string]int{}
	top := 0
	for i, a := range p.Actions {
		p.Totals.ByDecision[a.Decision.Label()]++
		if a.Overdue {
			p.Totals.Overdue++
		}
		if i < 3 {
			top += a.Closes
		}
	}
	if p.Totals.InPlan > 0 {
		p.Totals.TopThreeCloses = float64(top) / float64(p.Totals.InPlan)
	}
	sort.Slice(p.NotAffected, func(i, j int) bool { return p.NotAffected[i].Key < p.NotAffected[j].Key })
	return p
}

func (p *Plan) markUrgent(key, reason string) {
	if p.Urgent == nil {
		p.Urgent = map[string]string{}
	}
	p.Urgent[key] = reason
}

// group accumulates the findings one action closes.
type group struct {
	key, title, asset string
	kind              remediate.Kind
	steps             map[string]string // package -> target version, for consolidated rebuilds
	findings          []finding.Finding
	briefs            []brief.Brief
}

func (g *group) add(f finding.Finding, b brief.Brief) {
	g.findings = append(g.findings, f)
	g.briefs = append(g.briefs, b)
}

var verdictRank = map[brief.Verdict]int{
	brief.VerdictYes: 5, brief.VerdictLikely: 4, brief.VerdictPossible: 3, brief.VerdictUnlikely: 2, brief.VerdictNo: 1,
}

// lead picks the finding that sets the action's priority.
func (g *group) lead() int {
	best := 0
	for i := range g.briefs {
		if less(g.briefs[best], g.findings[best], g.briefs[i], g.findings[i]) {
			best = i
		}
	}
	return best
}

func less(a brief.Brief, fa finding.Finding, b brief.Brief, fb finding.Finding) bool {
	if a.Decision.Outcome.Rank() != b.Decision.Outcome.Rank() {
		return a.Decision.Outcome.Rank() < b.Decision.Outcome.Rank()
	}
	if verdictRank[a.Here.Verdict] != verdictRank[b.Here.Verdict] {
		return verdictRank[a.Here.Verdict] < verdictRank[b.Here.Verdict]
	}
	if fa.Threat.EPSS != fb.Threat.EPSS {
		return fa.Threat.EPSS < fb.Threat.EPSS
	}
	return fa.Threat.CVSSBase < fb.Threat.CVSSBase
}

// retitle names the highest fixed version among the group's findings: two
// CVEs fixed in 1.2.3 and 1.2.5 are both closed by 1.2.5, not by 1.2.3.
func (g *group) retitle() {
	if len(g.findings) < 2 || g.findings[0].Package == nil {
		return
	}
	best := g.findings[0].FixedVersion
	for _, f := range g.findings[1:] {
		if f.FixedVersion != "" && match.Compare(f.Package.Type, f.FixedVersion, best) > 0 {
			best = f.FixedVersion
		}
	}
	if best != "" && best != g.findings[0].FixedVersion {
		g.title = strings.Replace(g.title, g.findings[0].FixedVersion, best, 1)
	}
}

func (g *group) action(in Input, idx map[string]*asset.Asset, lane map[string]urgent.Entry) Action {
	if len(g.steps) <= 1 {
		g.retitle()
	}
	li := g.lead()
	lf, lb := g.findings[li], g.briefs[li]
	a := idx[g.asset]
	act := Action{
		Key: g.key, Kind: g.kind, Title: g.title, Asset: g.asset,
		Decision: lb.Decision.Outcome, Exploitable: lb.Here.Verdict, Lead: lf.Key(),
		Exploited: lb.Exploited.Summary, Here: lb.Here.Summary, IfExploited: lb.Impact.Story,
		Owner: ownerFor(in, a), Mix: map[string]int{}, Risk: remediate.RiskUnknown,
	}
	for pkg, ver := range g.steps {
		act.Steps = append(act.Steps, pkg+" → "+ver)
	}
	sort.Strings(act.Steps)

	internet := false
	if in.Graph != nil && in.Graph.EffectiveExposure(g.asset) == asset.ExposureInternet {
		internet = true
	}
	for i, f := range g.findings {
		b := g.briefs[i]
		act.Findings = append(act.Findings, f.Key())
		act.CVEs = appendUnique(act.CVEs, f.RuleID)
		act.Closes++
		act.Mix[b.Decision.Outcome.Label()]++

		opened := openedAt(f, idx[f.Asset], in.Now)
		window := in.Policy.Windows[b.Decision.Outcome]
		reason := fmt.Sprintf("SSVC %s: %s", b.Decision.Outcome.Label(), b.Decision.Outcome.Meaning())
		if b.Decision.Outcome == ssvc.Act && internet && in.Policy.InternetAct > 0 && in.Policy.InternetAct < window {
			window = in.Policy.InternetAct
			reason = "SSVC Act on an internet-facing asset"
		}
		// A score can demand immediate containment even when SSVC says
		// Track. Use the existing Act window without changing the decision.
		scoredUrgent := f.Score != nil && f.Score.Action == finding.ActionAct
		if scoredUrgent {
			limit := in.Policy.Windows[ssvc.Act]
			if internet && in.Policy.InternetAct > 0 && in.Policy.InternetAct < limit {
				limit = in.Policy.InternetAct
			}
			if limit > 0 && limit < window {
				window, reason = limit, "urgent score requires immediate action"
			}
		}
		due := opened.Add(window)
		e, expedited := lane[f.Key()]
		act.Urgent = act.Urgent || expedited || scoredUrgent || b.Decision.Outcome == ssvc.Act
		if expedited && e.DueAt.Before(due) {
			due, reason = e.DueAt, "fast lane: "+e.DueReason
		}
		if i == li && e.Ack != nil {
			act.Acknowledged = string(e.State)
		}
		// Acknowledgement alone never stops the clock. A resolution applies
		// only to this member, even when several findings share one action.
		if in.Now.After(due) && e.State != urgent.StateMitigated && e.State != urgent.StateAccepted {
			act.Overdue = true
		}
		if act.DueAt.IsZero() || due.Before(act.DueAt) {
			act.DueAt, act.DueReason, act.OpenedAt = due, reason, opened
		}
	}
	sort.Strings(act.CVEs)

	act.Why = why(act, lb, lf, internet)

	if c, ok := in.Candidates[lf.Key()]; ok {
		usage := remediate.Usage{Loaded: lf.Reachability == finding.ReachabilityLoaded || lf.Reachability == finding.ReachabilityExecuted || lf.Reachability == finding.ReachabilityExposed}
		for _, o := range remediate.Plan(lf, a, c, usage) {
			if o.Recommended {
				act.Risk = o.Risk
			}
		}
	} else if g.kind == remediate.KindBaseImage && act.Steps != nil {
		// Distro fixes inside one release are backports, built to change
		// nothing but the fix; that is a packaging policy, not a hope.
		act.Risk = remediate.RiskLow
	}
	act.Tested, act.TestDetail = tested(g.findings, in.Verified, in.Candidates)
	if c := lf.Consensus; c != nil {
		act.Scanners = c.Tier
		if n := len(c.Adjudication); n > 0 {
			act.Scanners += ": " + c.Adjudication[n-1]
		} else {
			act.Scanners += ": reported by " + strings.Join(c.Engines, ", ")
		}
	}
	return act
}

// supplyChain states where each image came from and what it stands on.
func supplyChain(in Input, p *Plan) []string {
	var out []string
	if in.Graph == nil {
		return nil
	}
	for _, f := range in.Findings {
		if f.Category == finding.CategorySupplyChain {
			p.Totals.Malicious++
		}
	}
	if p.Totals.Malicious > 0 {
		out = append(out, fmt.Sprintf("%d malicious package(s) found: remove them and treat anything that ran them as compromised", p.Totals.Malicious))
	}
	for _, a := range in.Graph.Assets {
		if a.Kind != asset.KindContainerImage {
			continue
		}
		if pv := a.Provenance; pv != nil {
			att := "no provenance attestation"
			for _, at := range pv.Attestations {
				if strings.Contains(at, "SLSA") {
					att = "SLSA provenance attached"
				}
			}
			if len(pv.Signatures) == 0 {
				out = append(out, fmt.Sprintf("%s: unsigned, %s, SBOM %s: nothing proves who published it", a.Name, att, yesNo(pv.SBOM)))
			} else {
				out = append(out, fmt.Sprintf("%s: %d signature(s), %s, SBOM %s; %s", a.Name, len(pv.Signatures), att, yesNo(pv.SBOM), pv.Detail))
			}
			if pv.Verified != "verified" {
				p.Totals.Unsigned++
			}
		} else {
			out = append(out, a.Name+": signatures and provenance were not checked (an offline scan, or --provenance=false)")
			p.Totals.Unsigned++
		}
		runtimes := false
		for _, l := range a.Lifecycle {
			line := l.Detail
			runtimes = runtimes || l.Runtime
			switch {
			case !l.Supported:
				p.Totals.Unsupported++
				line = "UNSUPPORTED: " + line + ". Every flaw found in it from now on will have no fix"
			case l.Behind:
				line = "BEHIND: " + line
			}
			out = append(out, line)
		}
		if runtimes {
			// What is and is not checked about them, said once.
			out = append(out, "A language runtime that no package manager installed is checked for two things: that its release line still gets fixes, and that it is the latest release of that line. Its vulnerabilities are not looked up one by one, so keep it on the latest release of a supported line")
		}
	}
	if len(p.Actions) > 0 && p.Actions[0].Kind == remediate.KindBaseImage {
		out = append(out, "Before rebuilding, pin the new base image by digest and check who published it: krino provenance IMAGE --signed-by ... --signed-by-issuer ...")
	}
	return out
}

func yesNo(b bool) string {
	if b {
		return "attached"
	}
	return "none"
}

// ownerFor resolves who owns an action. An image in a registry rarely says
// who owns it; the workloads running it usually do, so a confident answer
// from a workload beats a guess from the image.
func ownerFor(in Input, a *asset.Asset) owner.Assignment {
	best := in.Owners.For(a)
	if best.Confident || a == nil || in.Graph == nil {
		return best
	}
	for _, d := range in.Graph.Descendants(a.ID) {
		if o := in.Owners.For(d); o.Confident || (best.Owner == "" && o.Owner != "") {
			best = o
			if o.Confident {
				break
			}
		}
	}
	return best
}

func why(act Action, b brief.Brief, f finding.Finding, internet bool) string {
	var parts []string
	switch b.Exploited.Level {
	case "active":
		parts = append(parts, f.RuleID+" is being exploited")
	case "poc":
		parts = append(parts, f.RuleID+" has a public exploit")
	}
	if internet {
		parts = append(parts, "the asset is reachable from the internet")
	}
	switch b.Here.Verdict {
	case brief.VerdictYes:
		parts = append(parts, "the vulnerable code runs and is reachable here")
	case brief.VerdictLikely:
		parts = append(parts, "it is likely exploitable here")
	}
	if b.Weakness.Class != brief.ClassUnknown && b.Weakness.Name != "" {
		parts = append(parts, "it is "+article(b.Weakness.Name)+" "+b.Weakness.Name)
	}
	if act.Closes > 1 {
		parts = append(parts, fmt.Sprintf("one change closes %d findings", act.Closes))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("SSVC %s for %s", b.Decision.Outcome.Label(), f.RuleID)
	}
	s := strings.Join(parts, "; ")
	return strings.ToUpper(s[:1]) + s[1:]
}

func article(s string) string {
	if s != "" && strings.ContainsRune("aeiouAEIOU", rune(s[0])) {
		return "an"
	}
	return "a"
}

// EvidenceID prevents reuse across assets, installed packages and candidate
// versions. It is a lookup key, not a signature or a production approval.
func EvidenceID(f finding.Finding, c remediate.Candidate) string {
	fields := []string{"krino.verification/v1", f.Asset, f.RuleID, f.FixedVersion, c.Version, c.BaseImage}
	if p := f.Package; p != nil {
		fields = append(fields, p.PackageID, p.Name, p.Type, p.Version)
	}
	raw, _ := json.Marshal(fields)
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// A partial set of passes cannot establish that a combined change was tested.
func tested(fs []finding.Finding, results map[string]*verify.Result, candidates map[string]remediate.Candidate) (string, string) {
	var worst *verify.Result
	rank := map[verify.Verdict]int{verify.VerdictPass: 1, verify.VerdictPassWithWarnings: 2, verify.VerdictInconclusive: 3, verify.VerdictFailed: 4, verify.VerdictIncompatible: 5}
	missing := false
	for _, f := range fs {
		key := EvidenceID(f, candidates[f.Key()])
		r := results[key]
		if r == nil {
			missing = true
			continue
		}
		if rank[r.Verdict] == 0 || r.FindingID != f.RuleID || r.EvidenceID != key {
			r = &verify.Result{Verdict: verify.VerdictInconclusive, Headline: "invalid or ambiguous verification record"}
		}
		if worst == nil || rank[r.Verdict] > rank[worst.Verdict] {
			worst = r
		}
	}
	if worst == nil {
		return "", "not tested yet"
	}
	if missing && rank[worst.Verdict] < rank[verify.VerdictInconclusive] {
		return string(verify.VerdictInconclusive), "only some findings have matching verification results"
	}
	return string(worst.Verdict), worst.Headline
}

func sortActions(as []Action, now time.Time) {
	riskRank := map[remediate.Risk]int{remediate.RiskMechanical: 0, remediate.RiskLow: 1, remediate.RiskReview: 2, remediate.RiskUnknown: 3, remediate.RiskBreaking: 4}
	sort.SliceStable(as, func(i, j int) bool {
		a, b := as[i], as[j]
		if a.Urgent != b.Urgent {
			return a.Urgent
		}
		if a.Decision.Rank() != b.Decision.Rank() {
			return a.Decision.Rank() > b.Decision.Rank()
		}
		if a.Overdue != b.Overdue {
			return a.Overdue
		}
		if verdictRank[a.Exploitable] != verdictRank[b.Exploitable] {
			return verdictRank[a.Exploitable] > verdictRank[b.Exploitable]
		}
		if !a.DueAt.Equal(b.DueAt) {
			return a.DueAt.Before(b.DueAt)
		}
		if a.Closes != b.Closes {
			return a.Closes > b.Closes
		}
		if riskRank[a.Risk] != riskRank[b.Risk] {
			return riskRank[a.Risk] < riskRank[b.Risk]
		}
		return a.Key < b.Key
	})
}

// actionFor decides which change closes a finding.
func actionFor(f finding.Finding, a *asset.Asset, c remediate.Candidate) (key string, kind remediate.Kind, title string) {
	pkg, ver := pkgName(f), ""
	if f.Package != nil {
		ver = f.Package.Version
	}
	switch {
	case f.Category == finding.CategorySupplyChain || match.IsMalicious(f.RuleID):
		return f.Asset + "|remove|" + pkg, remediate.KindRemovePackage,
			fmt.Sprintf("Remove %s %s: it is a malicious package", pkg, ver)
	case c.BaseImage != "":
		return f.Asset + "|base|" + c.BaseImage, remediate.KindBaseImage,
			"Move to base image " + c.BaseImage
	case f.Drift:
		return f.Asset + "|runtime|" + pkg, remediate.KindRuntimeDependency,
			fmt.Sprintf("Change whatever installs %s at runtime: rebuilding the image will not fix it", pkg)
	case f.FixedVersion == "":
		// Grouped by source package: libc6 and libc-bin are one glibc, and
		// one fix will arrive for both.
		src := pkg
		if f.Package != nil && isOS(f.Package.Type) {
			src = sourceName(f, a)
		}
		if essential(f, a) {
			return f.Asset + "|nofix|" + src, remediate.KindMitigate,
				fmt.Sprintf("No fix yet for %s: part of the base system, so it cannot be removed; contain it and watch for a fix", src)
		}
		return f.Asset + "|nofix|" + src, remediate.KindMitigate,
			fmt.Sprintf("No fix yet for %s %s: remove it if the application does not need it; otherwise contain it and watch for a fix", src, ver)
	}
	if f.Package != nil && f.Package.Type == "golang" {
		if f.Package.Name == "stdlib" {
			return f.Asset + "|go|stdlib", remediate.KindPackageUpgrade, "Rebuild the Go programs with Go " + f.FixedVersion + " or later"
		}
		return f.Asset + "|upgrade|" + pkg, remediate.KindPackageUpgrade, fmt.Sprintf("Upgrade Go module %s to %s or later", pkg, f.FixedVersion)
	}
	if f.Package != nil && isOS(f.Package.Type) {
		src := sourceName(f, a)
		return f.Asset + "|os|" + src, remediate.KindBaseImage,
			fmt.Sprintf("Update %s to %s or later (rebuild on a patched base image)", src, f.FixedVersion)
	}
	return f.Asset + "|upgrade|" + pkg, remediate.KindPackageUpgrade, fmt.Sprintf("Upgrade %s to %s or later", pkg, f.FixedVersion)
}

// essential reports whether the distribution marks the package, or any
// package built from the same source, as one the system cannot do without.
// Debian marks libc-bin essential and not libc6; both are glibc, and neither
// can be removed.
func essential(f finding.Finding, a *asset.Asset) bool {
	if a == nil || f.Package == nil {
		return false
	}
	src := sourceName(f, a)
	for _, p := range a.Packages {
		if p.Essential && (p.ID == f.Package.PackageID || (p.SourceName != "" && p.SourceName == src)) {
			return true
		}
	}
	return false
}

func isOS(t string) bool { return t == "deb" || t == "apk" || t == "rpm" }

// sourceName groups binary packages by the source package they were built
// from: libssl3 and openssl are one fix, published once.
func sourceName(f finding.Finding, a *asset.Asset) string {
	if a != nil && f.Package != nil {
		if p, ok := a.FindPackage(f.Package.PackageID); ok && p.SourceName != "" {
			return p.SourceName
		}
	}
	return pkgName(f)
}

// consolidate merges every distro-package update on one image into one
// rebuild. In a container, distro fixes are taken by rebuilding on a patched
// base (or running the package upgrade in the build), and one rebuild takes
// every fix the distribution has published. Presenting them as twenty
// separate tickets would be accurate and useless.
func consolidate(groups map[string]*group, order []string, idx map[string]*asset.Asset, cands map[string]remediate.Candidate) []string {
	byAsset := map[string][]string{}
	for _, k := range order {
		if strings.HasPrefix(k, groups[k].asset+"|os|") {
			byAsset[groups[k].asset] = append(byAsset[groups[k].asset], k)
		}
	}
	var out []string
	merged := map[string]bool{}
	for _, k := range order {
		gr := groups[k]
		if merged[k] {
			continue
		}
		if !strings.HasPrefix(k, gr.asset+"|os|") {
			out = append(out, k)
			continue
		}
		keys := byAsset[gr.asset]
		if len(keys) < 2 {
			gr.steps = map[string]string{}
			for _, f := range gr.findings {
				bumpStep(gr.steps, sourceName(f, idx[f.Asset]), f.FixedVersion, f.Package.Type)
			}
			out = append(out, k)
			continue
		}
		a := idx[gr.asset]
		distro := "the base image"
		if a != nil && a.Platform.Distro != "" {
			distro = strings.TrimSpace(a.Platform.Distro + " " + a.Platform.DistroVersion)
		}
		all := &group{key: gr.asset + "|rebuild", kind: remediate.KindBaseImage, asset: gr.asset, steps: map[string]string{}}
		for _, kk := range keys {
			merged[kk] = true
			for i, f := range groups[kk].findings {
				all.add(f, groups[kk].briefs[i])
				bumpStep(all.steps, sourceName(f, a), f.FixedVersion, f.Package.Type)
			}
			delete(groups, kk)
		}
		all.title = fmt.Sprintf("Rebuild on a patched %s base image: updates %d packages", distro, len(all.steps))
		if a != nil {
			for _, l := range a.Lifecycle {
				if l.OS() && l.Latest != "" {
					all.title = fmt.Sprintf("Rebuild on a patched %s base image (current point release %s): updates %d packages", distro, l.Latest, len(all.steps))
				}
			}
		}
		groups[all.key] = all
		out = append(out, all.key)
	}
	return out
}

// Fold only ordinary unfixed Track groups. Either an urgent score or a
// fast-lane entry keeps the whole shared mitigation visible.
func watchlist(groups map[string]*group, order []string, idx map[string]*asset.Asset, lane map[string]urgent.Entry) []string {
	byAsset := map[string]*group{}
	var out []string
	for _, k := range order {
		gr := groups[k]
		if gr == nil {
			continue
		}
		onlyTrack := gr.kind == remediate.KindMitigate
		for i, b := range gr.briefs {
			f := gr.findings[i]
			_, expedited := lane[f.Key()]
			if b.Decision.Outcome != ssvc.Track || expedited || (f.Score != nil && f.Score.Action == finding.ActionAct) {
				onlyTrack = false
				break
			}
		}
		if !onlyTrack {
			out = append(out, k)
			continue
		}
		w, ok := byAsset[gr.asset]
		if !ok {
			w = &group{key: gr.asset + "|watch", kind: remediate.KindAccept, asset: gr.asset, steps: map[string]string{}}
			byAsset[gr.asset] = w
			groups[w.key] = w
			out = append(out, w.key)
		}
		for i, f := range gr.findings {
			w.add(f, gr.briefs[i])
			name := pkgName(f)
			if f.Package != nil && isOS(f.Package.Type) {
				name = sourceName(f, idx[f.Asset])
			}
			w.steps[name] = "no fix published"
		}
		delete(groups, k)
	}
	for _, w := range byAsset {
		w.title = fmt.Sprintf("Watch %d unfixed package(s): no fix is published and nothing here needs work yet; re-evaluation will move them if that changes", len(w.steps))
	}
	return out
}

func bumpStep(steps map[string]string, pkg, ver, typ string) {
	if cur, ok := steps[pkg]; !ok || match.Compare(typ, ver, cur) > 0 {
		steps[pkg] = ver
	}
}

func openedAt(f finding.Finding, a *asset.Asset, now time.Time) time.Time {
	switch {
	case !f.FirstSeen.IsZero():
		return f.FirstSeen
	case a != nil && !a.CollectedAt.IsZero():
		return a.CollectedAt
	}
	return now
}

func pkgName(f finding.Finding) string {
	if f.Package == nil {
		return ""
	}
	return f.Package.Name
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}
