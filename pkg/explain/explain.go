// Package explain turns a scan into something a person can read and act on.
//
// A scanner's output is a table of identifiers. What somebody responsible for
// a system needs is different: what each flaw is, how an attack on it would
// go, whether anyone is attacking it, whether it can be attacked here, what
// happens if it is, and whether it needs fixing at all. Every answer in a
// Report is computed from the scan's own evidence by the engines in
// pkg/brief, pkg/ssvc and pkg/plan; this package only chooses words for it
// and groups it the way a reader looks for it. Nothing here calls a model,
// and nothing here invents a fact: where the evidence is missing the report
// says "unknown", because unknown is not the same as safe.
package explain

import (
	"fmt"
	"sort"
	"strings"
	"time"

	risks "github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/ssvc"
)

// Bucket is the decision in words a reader does not need a glossary for.
type Bucket string

const (
	// FixNow is for flaws that should not wait for a release cycle.
	FixNow Bucket = "fix_now"
	// FixSoon is for flaws to fix ahead of the normal schedule.
	FixSoon Bucket = "fix_soon"
	// Routine is for flaws the next ordinary update should pick up.
	Routine Bucket = "routine"
	// Watch is for flaws with nothing to apply yet and no urgency.
	Watch Bucket = "watch"
	// NoAction is for flaws that do not apply where they were found.
	NoAction Bucket = "no_action"
)

// Buckets lists every bucket, most urgent first.
func Buckets() []Bucket { return []Bucket{FixNow, FixSoon, Routine, Watch, NoAction} }

// Label is the bucket as a heading.
func (b Bucket) Label() string {
	switch b {
	case FixNow:
		return "Fix now"
	case FixSoon:
		return "Fix soon"
	case Routine:
		return "Fix in a routine update"
	case Watch:
		return "Watch"
	case NoAction:
		return "No action needed here"
	}
	return string(b)
}

// Meaning says what the bucket asks of the reader.
func (b Bucket) Meaning() string {
	switch b {
	case FixNow:
		return "Do not wait for the next release cycle. Tell whoever is responsible for the system."
	case FixSoon:
		return "Fix ahead of your normal update schedule."
	case Routine:
		return "A fix exists. Pick it up in your next ordinary update; nothing here justifies an emergency."
	case Watch:
		return "No fix is published and nothing here is urgent. Krino will raise it if that changes."
	case NoAction:
		return "The flaw is present in the software but cannot be used against it where it runs."
	}
	return ""
}

func (b Bucket) rank() int {
	switch b {
	case FixNow:
		return 5
	case FixSoon:
		return 4
	case Routine:
		return 3
	case Watch:
		return 2
	case NoAction:
		return 1
	}
	return 0
}

// Report is the whole explanation of one scan.
type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	// Scope says what was scanned, in a phrase: "1 image", "cluster prod".
	Scope    string `json:"scope"`
	Headline string `json:"headline"`
	// Takeaways are the two or three sentences a manager reads.
	Takeaways []string `json:"takeaways"`
	Counts    Counts   `json:"counts"`
	Targets   []Target `json:"targets"`
	Fixes     []Fix    `json:"fixes"`
	Vulns     []Vuln   `json:"vulnerabilities"`
	// Gaps are things the scan could not read. A report with gaps is not a
	// clean report, whatever the counts say.
	Gaps        []string `json:"gaps,omitempty"`
	Assumptions []string `json:"assumptions,omitempty"`
	SupplyChain []string `json:"supply_chain,omitempty"`
	Sources     []Source `json:"sources,omitempty"`
	// AI describes the targets that are AI workloads: what makes each one
	// so, and what is in its model files.
	AI []AIWorkload `json:"ai_workloads,omitempty"`
	// Left is what images hold that is not a vulnerability: credentials
	// left in them, and signs that something was put there to do harm.
	Left []LeftBehind `json:"left_in_images,omitempty"`
	// Accepted are the vulnerabilities someone has decided to live with
	// for now, and Lapsed those whose acceptance has ended.
	Accepted []AcceptedRisk `json:"accepted_for_now,omitempty"`
	Lapsed   []AcceptedRisk `json:"acceptance_ended,omitempty"`
	// Model says which AI model was used and how it went. Nil when none
	// was connected, which is the default.
	Model *ModelUse `json:"ai_model,omitempty"`

	// private lists what the customer calls things: images, registries,
	// namespaces, workloads, service accounts, secrets, nodes. It is used
	// only to keep those names out of anything sent to a model.
	private []privateName
}

// privateName is one name of the customer's, and what kind of thing it names.
type privateName struct{ kind, name string }

// Counts are unique vulnerabilities per decision.
type Counts struct {
	Vulnerabilities int            `json:"vulnerabilities"`
	Findings        int            `json:"findings"`
	Images          int            `json:"images"`
	ByBucket        map[Bucket]int `json:"by_decision"`
	// ExploitedNow counts vulnerabilities attackers are known to be using.
	ExploitedNow int `json:"exploited_now"`
	// UnsafeModels counts AI model files that would run commands when loaded.
	UnsafeModels int `json:"model_files_that_run_commands,omitempty"`
	// ChangedModels counts AI model files that differ from what their
	// signature says they contained when signed.
	ChangedModels int `json:"model_files_changed_since_signing,omitempty"`
	// UnreadModels counts AI model files in a format that can run code
	// which Krino could not read. What they would do is not known.
	UnreadModels int `json:"model_files_not_checked,omitempty"`
	// Accepted counts vulnerabilities left out of every other count
	// because someone has accepted the risk for now.
	Accepted int `json:"accepted_for_now,omitempty"`
	// Credentials counts credentials found in images whose form leaves no
	// doubt, PossibleCredentials values that only read like a password,
	// and SignsOfHarm things that have no ordinary reason to be there.
	Credentials         int `json:"credentials_in_images,omitempty"`
	PossibleCredentials int `json:"possible_credentials_in_images,omitempty"`
	SignsOfHarm         int `json:"signs_of_harm,omitempty"`
}

// Target is one thing that was scanned.
type Target struct {
	Name     string         `json:"name"`
	Digest   string         `json:"digest,omitempty"`
	OS       string         `json:"os,omitempty"`
	Packages int            `json:"packages"`
	RunsAs   string         `json:"runs_as,omitempty"`
	RunsIn   []string       `json:"runs_in,omitempty"`
	Exposure string         `json:"exposure,omitempty"`
	ByBucket map[Bucket]int `json:"by_decision"`
	Gaps     []string       `json:"gaps,omitempty"`
	// AI is set when the image runs, serves or calls AI models.
	AI bool `json:"ai_workload,omitempty"`
}

// Fix is one change, and everything it closes.
type Fix struct {
	Rank   int    `json:"rank"`
	Title  string `json:"title"`
	Bucket Bucket `json:"decision"`
	Label  string `json:"decision_label"`
	Target string `json:"target"`
	// Closes is how many distinct vulnerabilities this one change removes.
	Closes int       `json:"closes"`
	Why    string    `json:"why"`
	Due    time.Time `json:"due"`
	// NoFix is set when the change installs nothing: remove it, contain it
	// or watch it. Such a change deals with vulnerabilities; it does not
	// close them.
	NoFix bool `json:"no_fix,omitempty"`
	// Overdue is set when the deadline had already passed when the scan
	// ran, which is what a long-known exploited flaw looks like on a first
	// scan: CISA's deadline for it was set when it was listed.
	Overdue bool     `json:"overdue,omitempty"`
	Steps   []string `json:"steps,omitempty"`
	// Lead is the vulnerability that sets this fix's priority.
	Lead  string   `json:"lead"`
	Vulns []string `json:"vulnerabilities"`
	Owner string   `json:"owner,omitempty"`
	// Options are the ways to deal with it, smallest change first.
	Options []FixOption `json:"options,omitempty"`
	// Patch is the package update a playbook can carry out, when the
	// smallest option is one Krino can automate.
	Patch *Patch `json:"package_update,omitempty"`
}

// Vuln is one vulnerability, explained once however many packages and
// images carry it.
type Vuln struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Kind is the family of flaw, which is what the report lists
	// vulnerabilities under: a reader recognises "runs an attacker's
	// commands", not a CVE number.
	Kind      Kind   `json:"kind"`
	KindLabel string `json:"kind_label"`
	// Software is the first affected package, and SoftwareKind what sort
	// of thing it is ("Python library", "operating system package").
	Software     string `json:"software,omitempty"`
	SoftwareKind string `json:"software_kind,omitempty"`

	Bucket Bucket `json:"decision"`
	// Label is the bucket's heading adjusted for this case: "Fix now" reads
	// differently when there is no fix to apply.
	Label string `json:"decision_label"`
	// Why is the reason for the decision in one or two sentences. Urgent and
	// Holds are the same reasons as two lists, one for each side.
	Why    string   `json:"why"`
	Urgent []string `json:"more_urgent_because,omitempty"`
	Holds  []string `json:"less_urgent_because,omitempty"`

	// Plain is the risk in one sentence, for a reader who is not a security
	// specialist: who could do what, and what they would need.
	Plain string `json:"in_plain_terms"`
	// Official states what the official record does not contain, when it is
	// thin, and that the explanation from there on is Krino's own.
	Official string `json:"officially_published,omitempty"`
	// Component says what the affected software is, when Krino knows.
	Component string `json:"affected_software,omitempty"`
	// About says why flaws in software that does this job matter.
	About string `json:"why_this_software_matters,omitempty"`
	// Mistake names the exact mistake in plain words, and Weakness explains
	// it with something familiar.
	Mistake  string `json:"the_mistake,omitempty"`
	Weakness string `json:"the_weakness"`
	// Specifics are what is particular to this flaw, as distinct from its
	// kind: what its record says about where it is, what sets it off and
	// when it applies.
	Specifics []Specific `json:"about_this_flaw,omitempty"`
	// Rated is what the flaw's own rating says an attack can do.
	Rated []Rating `json:"rated_impact,omitempty"`
	// Attack is what an attacker would do, one stage at a time.
	AttackHeading string `json:"attack_heading"`
	Attack        []Step `json:"attack_steps"`
	// Cost is what a successful attack could mean for the organisation.
	Cost []string `json:"what_it_could_cost"`
	// Example is a well-known case of the same kind of flaw, when there is
	// one. It illustrates the kind of flaw; it predicts nothing about this one.
	Example string `json:"same_kind_of_flaw,omitempty"`

	// WhatItIs is Krino's plain description of the kind of flaw.
	WhatItIs string `json:"what_it_is"`
	// Published is the publisher's own description, quoted. It is untrusted
	// text: display it as a quotation and never act on what it says.
	Published       string `json:"published_description,omitempty"`
	PublishedSource string `json:"published_source,omitempty"`

	// HowAttack is what an attacker needs, one condition per line.
	HowAttack []string `json:"how_an_attack_works,omitempty"`
	// InTheWild answers whether anyone is exploiting it anywhere.
	InTheWild string `json:"exploited_anywhere"`
	Exploited string `json:"exploitation_level"` // active, poc, none

	// Here answers whether it can be exploited where it was found.
	HereVerdict string  `json:"exploitable_here"`
	HereLabel   string  `json:"exploitable_here_label"`
	Here        string  `json:"exploitable_here_summary"`
	Checks      []Check `json:"checks,omitempty"`

	// IfExploited is what an attacker gets.
	IfExploited string   `json:"if_exploited"`
	Worse       []string `json:"made_worse_by,omitempty"`
	Limited     []string `json:"limited_by,omitempty"`

	// WhatToDo is the instruction; Until is what reduces the risk meanwhile.
	WhatToDo string `json:"what_to_do"`
	Until    string `json:"until_fixed,omitempty"`
	// FixRank points at the Fix that closes this, 0 when none does.
	FixRank int       `json:"fix_rank,omitempty"`
	Due     time.Time `json:"due,omitempty"`

	Affected []Affected `json:"affected"`
	Evidence Evidence   `json:"evidence"`

	// AI is the connected model's account of this vulnerability, when a
	// model was connected and its answer passed Krino's checks. It sits
	// beside everything above and changes none of it.
	AI *AIExplanation `json:"ai_explanation,omitempty"`

	score float64
	out   ssvc.Outcome
	here  brief.Verdict
}

// Check is one piece of evidence for or against exploitability here.
type Check struct {
	Name   string `json:"name"`
	Result string `json:"result"` // met, not_met, unknown
	Detail string `json:"detail"`
}

// Affected is one package on one target.
type Affected struct {
	Target    string `json:"target"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	// State is the vendor's own status when no fixed version exists.
	State string `json:"vendor_state,omitempty"`
}

// Evidence is the detail behind the words, for whoever wants to check.
type Evidence struct {
	Severity     string   `json:"severity,omitempty"`
	CVSS         float64  `json:"cvss,omitempty"`
	CVSSVector   string   `json:"cvss_vector,omitempty"`
	EPSS         float64  `json:"epss,omitempty"`
	KEV          bool     `json:"known_exploited,omitempty"`
	Weaknesses   []string `json:"weaknesses,omitempty"`
	Advisories   []string `json:"advisories,omitempty"`
	DataSources  []string `json:"data_sources,omitempty"`
	ExploitRefs  []string `json:"exploit_references,omitempty"`
	Decision     string   `json:"ssvc_outcome"`
	DecisionWith []string `json:"ssvc_inputs"`
	Table        string   `json:"ssvc_table"`
	Record       string   `json:"record,omitempty"`
}

// Source is one data source the scan relied on, and how fresh it was.
type Source struct {
	Name    string    `json:"name"`
	Updated time.Time `json:"updated,omitempty"`
	Problem string    `json:"problem,omitempty"`
	// Saved is set when the source was read from a copy kept by an
	// earlier scan, not from the publisher.
	Saved bool `json:"saved_copy,omitempty"`
}

// Input is what a report is built from.
type Input struct {
	Scope    string
	Findings []finding.Finding
	Graph    *asset.Graph
	Plan     *plan.Plan
	Feeds    []feed.State
	// Accepted are findings left out of Findings because someone has
	// accepted the risk for now, and Lapsed are findings still in it whose
	// acceptance has ended.
	Accepted, Lapsed []risks.Covered
	// Gaps are things the caller could not read at all (an image that would
	// not pull, a registry page that was refused), beyond the gaps recorded
	// on each asset.
	Gaps []string
	// PoliciesRead is set when the cluster's network policies were read
	// in full, so a workload that none selects is known to have none.
	PoliciesRead bool
	Now          time.Time
}

// Build writes the report.
func Build(in Input) *Report {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	r := &Report{GeneratedAt: in.Now, Scope: in.Scope, Counts: Counts{ByBucket: map[Bucket]int{}}}
	r.Gaps = append(r.Gaps, in.Gaps...)
	idx := map[string]*asset.Asset{}
	if in.Graph != nil {
		idx = in.Graph.ByID()
	}
	p := in.Plan
	if p == nil {
		p = &plan.Plan{Briefs: map[string]brief.Brief{}}
	}

	// Why each excluded finding was excluded, and which fix closes each
	// finding that was not.
	excluded := map[string]plan.Excluded{}
	for _, e := range p.NotAffected {
		excluded[e.Key] = e
	}
	fixOf := map[string]*plan.Action{}
	for i := range p.Actions {
		for _, k := range p.Actions[i].Findings {
			fixOf[k] = &p.Actions[i]
		}
	}

	type member struct {
		f      finding.Finding
		b      brief.Brief
		bucket Bucket
		urgent string
		ex     *plan.Excluded
	}
	groups := map[string][]member{}
	var order []string
	// The most urgent decision for each vulnerability on each target: one
	// flaw in two packages is one thing to deal with, counted once.
	perTarget := map[string]map[string]Bucket{}
	for _, f := range in.Findings {
		if f.Category != finding.CategoryVulnerability && f.Category != finding.CategorySupplyChain && f.Category != "" {
			continue
		}
		if f.Suppressed() && !(f.VEX != nil && f.VEX.Status == finding.VEXNotAffected) {
			continue // set aside by policy; the plan lists these separately
		}
		r.Counts.Findings++
		b, ok := p.Briefs[f.Key()]
		if !ok {
			b = brief.Build(f, in.Graph, brief.Options{Mission: p.Policy.Mission})
		}
		m := member{f: f, b: b}
		if e, ok := excluded[f.Key()]; ok {
			m.ex = &e
		}
		m.urgent = p.Urgent[f.Key()]
		m.bucket = bucketFor(b.Decision.Outcome, f.FixedVersion != "", m.ex != nil, m.urgent != "")
		if _, seen := groups[f.RuleID]; !seen {
			order = append(order, f.RuleID)
		}
		groups[f.RuleID] = append(groups[f.RuleID], m)
	}

	for _, id := range order {
		ms := groups[id]
		// The lead is the most urgent instance: it is the one the reader has
		// to act on, so it is the one explained.
		sort.SliceStable(ms, func(i, j int) bool {
			if ms[i].bucket.rank() != ms[j].bucket.rank() {
				return ms[i].bucket.rank() > ms[j].bucket.rank()
			}
			if verdictRank(ms[i].b.Here.Verdict) != verdictRank(ms[j].b.Here.Verdict) {
				return verdictRank(ms[i].b.Here.Verdict) > verdictRank(ms[j].b.Here.Verdict)
			}
			return ms[i].f.Score.Value > ms[j].f.Score.Value
		})
		lead := ms[0]
		f, b := lead.f, lead.b

		v := Vuln{ID: id, Bucket: lead.bucket, score: f.Score.Value, out: b.Decision.Outcome, here: b.Here.Verdict}
		ki := kindOf(b.Weakness.Class)
		v.Kind, v.KindLabel = ki.Kind, ki.Label
		if f.Package != nil {
			v.Software, v.SoftwareKind = f.Package.Name, softwareKind(f.Package.Type)
		}
		names := map[string]bool{}
		var pkgNames []string
		hasFix := false
		for _, m := range ms {
			af := Affected{Target: targetName(idx[m.f.Asset], m.f.Asset)}
			if m.f.Package != nil {
				af.Package, af.Installed = m.f.Package.Name, m.f.Package.Version
				if !names[m.f.Package.Name] {
					names[m.f.Package.Name] = true
					pkgNames = append(pkgNames, m.f.Package.Name)
				}
			}
			af.Fixed = m.f.FixedVersion
			if af.Fixed == "" {
				af.State = vendorState(m.f.FixState)
			} else {
				hasFix = true
			}
			v.Affected = append(v.Affected, af)

			t := af.Target
			if perTarget[t] == nil {
				perTarget[t] = map[string]Bucket{}
			}
			if cur, ok := perTarget[t][id]; !ok || m.bucket.rank() > cur.rank() {
				perTarget[t][id] = m.bucket
			}
		}
		sort.SliceStable(v.Affected, func(i, j int) bool {
			if v.Affected[i].Target != v.Affected[j].Target {
				return v.Affected[i].Target < v.Affected[j].Target
			}
			return v.Affected[i].Package < v.Affected[j].Package
		})

		v.Title = title(f, b, pkgNames)
		v.WhatItIs = whatItIs(b, pkgNames)
		v.Published, v.PublishedSource = published(f)
		v.HowAttack = howAttack(b.Conditions)
		v.Exploited = b.Exploited.Level
		v.InTheWild = inTheWild(f, b)
		v.HereVerdict = string(b.Here.Verdict)
		v.HereLabel = hereLabel(b.Here.Verdict)
		v.Here = hereText(b.Here)
		for _, c := range b.Here.Checks {
			v.Checks = append(v.Checks, Check{Name: c.Name, Result: c.Result, Detail: c.Detail})
		}
		v.IfExploited = baseStory(b.Impact.Story)
		if strings.Contains(v.IfExploited, "does not describe in enough detail") {
			v.IfExploited = ""
		}
		v.Worse, v.Limited = b.Impact.Amplifiers, b.Impact.Limits

		act := fixOf[f.Key()]
		v.Label = label(lead.bucket, hasFix)
		v.Why, v.Urgent, v.Holds = why(lead.bucket, f, b, lead.ex, hasFix)
		story := tell(f, b, pkgNames, exposureOf(in.Graph, f.Asset), in.Now)
		v.Plain, v.Weakness, v.Attack, v.Cost, v.Example = story.Plain, story.Weakness, story.Attack, story.Cost, story.Example
		v.Component, v.About, v.Mistake, v.Specifics, v.Rated = story.Component, story.About, story.Mistake, story.Specifics, story.Rated
		v.Official = story.Official
		v.AttackHeading = attackHeading(v.Exploited)
		v.WhatToDo, v.Until = whatToDo(lead.bucket, f, b, act, hasFix)
		if act != nil && lead.bucket != NoAction {
			v.FixRank, v.Due = act.Rank, act.DueAt
		}
		v.Evidence = evidence(f, b)

		r.Vulns = append(r.Vulns, v)
		r.Counts.ByBucket[v.Bucket]++
		if v.Exploited == "active" && v.Bucket != NoAction {
			r.Counts.ExploitedNow++
		}
	}
	r.Counts.Vulnerabilities = len(r.Vulns)

	sort.SliceStable(r.Vulns, func(i, j int) bool {
		a, b := r.Vulns[i], r.Vulns[j]
		if a.Bucket.rank() != b.Bucket.rank() {
			return a.Bucket.rank() > b.Bucket.rank()
		}
		if exploitRank(a.Exploited) != exploitRank(b.Exploited) {
			return exploitRank(a.Exploited) > exploitRank(b.Exploited)
		}
		if a.out.Rank() != b.out.Rank() {
			return a.out.Rank() > b.out.Rank()
		}
		if verdictRank(a.here) != verdictRank(b.here) {
			return verdictRank(a.here) > verdictRank(b.here)
		}
		if a.score != b.score {
			return a.score > b.score
		}
		return a.ID < b.ID
	})

	// Fixes, in the plan's order. A fix is as urgent as the most urgent
	// vulnerability it closes.
	byID := map[string]*Vuln{}
	order2 := map[string]int{}
	for i := range r.Vulns {
		byID[r.Vulns[i].ID] = &r.Vulns[i]
		order2[r.Vulns[i].ID] = i
	}
	byKey := map[string]finding.Finding{}
	for _, f := range in.Findings {
		byKey[f.Key()] = f
	}
	for _, act := range p.Actions {
		fx := Fix{
			Rank: act.Rank, Title: sentence(act.Title), Target: targetName(idx[act.Asset], act.Asset),
			Closes: len(act.CVEs), Due: act.DueAt, Steps: act.Steps, Vulns: act.CVEs, Owner: act.Owner.Owner,
			Bucket: Watch,
		}
		// A change that installs nothing (remove it, contain it, watch it)
		// has no fix to apply, however urgent it is.
		applies := act.Kind != remediate.KindMitigate && act.Kind != remediate.KindAccept
		var lead *Vuln
		for _, id := range act.CVEs {
			v := byID[id]
			if v == nil || v.FixRank != act.Rank {
				continue
			}
			if lead == nil || order2[v.ID] < order2[lead.ID] {
				lead = v // the report's own order: most urgent first
			}
		}
		if lead != nil {
			fx.Lead, fx.Bucket = lead.ID, lead.Bucket
			fx.Why = strings.TrimSpace(fmt.Sprintf("The most serious vulnerability this deals with is %s (%s). %s", lead.ID, lead.Title, wildShort(lead.Exploited)))
		}
		if !applies && fx.Bucket == Routine {
			fx.Bucket = Watch
		}
		fx.Label, fx.NoFix = label(fx.Bucket, applies), !applies
		fx.Overdue = !fx.Due.IsZero() && fx.Due.Before(in.Now) && fx.Bucket != Watch
		var members []finding.Finding
		for _, k := range act.Findings {
			if f, ok := byKey[k]; ok {
				members = append(members, f)
			}
		}
		fx.Options, fx.Patch = optionsFor(&act, idx[act.Asset], members, lead)
		r.Fixes = append(r.Fixes, fx)
	}

	// Targets.
	if in.Graph != nil {
		r.private = privateNames(in.Graph)
		for i := range in.Graph.Assets {
			a := &in.Graph.Assets[i]
			if a.Kind != asset.KindContainerImage && len(a.Packages) == 0 {
				continue
			}
			t := Target{Name: targetName(a, a.ID), Digest: a.Source.Digest, Packages: len(a.Packages), Gaps: a.Gaps, ByBucket: map[Bucket]int{}}
			if a.Platform.Distro != "" {
				t.OS = strings.TrimSpace(a.Platform.Distro + " " + a.Platform.DistroVersion)
			} else {
				t.OS = a.Platform.OS
			}
			switch a.User {
			case "", "0", "root":
				t.RunsAs = "root"
			default:
				t.RunsAs = "user " + a.User
			}
			at := placed{exposure: in.Graph.EffectiveExposure(a.ID), policiesRead: in.PoliciesRead}
			for _, d := range in.Graph.Descendants(a.ID) {
				if d.Workload != nil && d.Workload.Name != "" {
					t.RunsIn = appendUnique(t.RunsIn, strings.Trim(d.Workload.Namespace+"/"+d.Workload.Name, "/"))
					at.runs = append(at.runs, d.Workload)
				}
			}
			sort.Strings(t.RunsIn)
			t.Exposure = exposureWords(in.Graph.EffectiveExposure(a.ID))
			for _, b := range perTarget[t.Name] {
				t.ByBucket[b]++
			}
			for _, g := range a.Gaps {
				r.Gaps = append(r.Gaps, t.Name+": "+g)
			}
			at.fixNow = t.ByBucket[FixNow]
			if w := aiWorkload(a, t, at); w != nil {
				t.AI = true
				r.AI = append(r.AI, *w)
				r.Counts.UnsafeModels += w.RunsCommands
				r.Counts.ChangedModels += w.Changed
				r.Counts.UnreadModels += w.NotRead
			}
			if l := leftBehind(a, t.Name); l != nil {
				r.Left = append(r.Left, *l)
				r.Counts.Credentials += l.Sure
				r.Counts.PossibleCredentials += len(l.Credentials) - l.Sure
				r.Counts.SignsOfHarm += len(l.Harm)
			}
			r.Targets = append(r.Targets, t)
		}
		finishAI(r.AI)
	}
	r.Counts.Images = len(r.Targets)

	r.Assumptions = assumptions(p)
	r.SupplyChain = p.SupplyChain
	for _, s := range in.Feeds {
		src := Source{Name: strings.Trim(s.SourceID+" "+s.Scope, " "), Updated: s.LastSuccess, Saved: s.Saved}
		if s.LastError != "" {
			src.Problem = s.LastError
		} else if s.LastSuccess.IsZero() {
			src.Problem = "never read successfully"
		}
		r.Sources = append(r.Sources, src)
	}
	sort.SliceStable(r.Sources, func(i, j int) bool { return r.Sources[i].Name < r.Sources[j].Name })

	r.Headline, r.Takeaways = summarize(r)
	if n := r.Counts.UnsafeModels; n > 0 {
		// Not a CVE, and more urgent than most: say it first.
		r.Takeaways = append([]string{fmt.Sprintf("%s would run commands the moment an application loads %s. See the AI workloads tab.",
			plural(n, "AI model file", "AI model files"), map[bool]string{true: "it", false: "them"}[n == 1])}, r.Takeaways...)
	}
	if n := r.Counts.ChangedModels; n > 0 {
		r.Takeaways = append([]string{fmt.Sprintf("%s different from what the signature shipped with %s says was signed. See the AI workloads tab.",
			plural(n, "AI model file is", "AI model files are"), map[bool]string{true: "it", false: "them"}[n == 1])}, r.Takeaways...)
	}
	if n := r.Counts.UnreadModels; n > 0 {
		// Not read is not the same as safe, and the reader should not
		// have to open a tab to learn that part was not checked.
		r.Takeaways = append(r.Takeaways, fmt.Sprintf("%s in a format that can run code when loaded, and Krino could not read %s. What %s would do is not known. See the AI workloads tab.",
			plural(n, "AI model file is", "AI model files are"), map[bool]string{true: "it", false: "them"}[n == 1], map[bool]string{true: "it", false: "they"}[n == 1]))
	}
	r.Takeaways = append(leftTakeaways(r), r.Takeaways...)
	r.Accepted, r.Lapsed = acceptedView(in.Accepted, in.Now), acceptedView(in.Lapsed, in.Now)
	r.Counts.Accepted = distinct(r.Accepted)
	if n := r.Counts.Accepted; n > 0 {
		// "No known vulnerabilities found" would not be true, and "1
		// found" would leave out what was found and set aside.
		if r.Counts.Vulnerabilities == 0 {
			r.Headline = fmt.Sprintf("%s: nothing to act on, and %s for now", r.Scope, plural(n, "vulnerability accepted", "vulnerabilities accepted"))
			r.Takeaways = nil
		} else {
			r.Headline += fmt.Sprintf(", and %d more accepted for now", n)
		}
	}
	r.Takeaways = append(r.Takeaways, acceptedTakeaways(r)...)
	return r
}

// bucketFor maps CISA's decision and the facts onto the reader's question:
// does this need fixing, and how soon.
func bucketFor(out ssvc.Outcome, hasFix, notAffected, urgent bool) Bucket {
	switch {
	case notAffected:
		return NoAction
	case out == ssvc.Act, urgent:
		// The decision table weighs four things. Being on the list of flaws
		// under attack, or likely to be attacked within the month, is urgent
		// whatever the table says, and the plan already gives these the
		// shortest deadline.
		return FixNow
	case out == ssvc.Attend:
		return FixSoon
	case hasFix:
		return Routine
	}
	return Watch
}

// label adjusts the heading when the decision is urgent but nothing can be
// installed: telling somebody to "fix now" what has no fix is not advice.
func label(b Bucket, hasFix bool) string {
	if !hasFix {
		switch b {
		case FixNow:
			return "Act now: no fix exists yet"
		case FixSoon:
			return "Act soon: no fix exists yet"
		}
	}
	return b.Label()
}

func title(f finding.Finding, b brief.Brief, pkgs []string) string {
	if f.VulnTitle != "" {
		return f.VulnTitle
	}
	// Red Hat's per-CVE titles describe the flaw; advisory titles describe
	// the update ("openssl security update") and say nothing about it.
	if f.Feed == "redhat-vex" && f.Title != "" {
		return f.Title
	}
	what := "Security flaw"
	if b.Weakness.Class != brief.ClassUnknown && b.Weakness.Name != "" {
		what = strings.ToUpper(b.Weakness.Name[:1]) + b.Weakness.Name[1:]
	}
	if len(pkgs) == 0 {
		return what
	}
	return what + " in " + pkgs[0]
}

func whatItIs(b brief.Brief, pkgs []string) string {
	where := "this software"
	switch len(pkgs) {
	case 0:
	case 1:
		where = pkgs[0]
	case 2:
		where = pkgs[0] + " and " + pkgs[1]
	default:
		where = fmt.Sprintf("%s and %d related packages", pkgs[0], len(pkgs)-1)
	}
	if b.Weakness.Class == brief.ClassUnknown || b.Weakness.Name == "" {
		return fmt.Sprintf("A security flaw in %s. The published data does not say what kind of flaw it is, so Krino judges it by its severity ratings alone.", where)
	}
	gives := b.Impact.Gives
	s := fmt.Sprintf("%s %s flaw in %s.", article(b.Weakness.Name), b.Weakness.Name, where)
	if strings.HasPrefix(b.Weakness.Name, "flaw ") {
		// Named from its effect ("flaw exposing data") when no flaw type is
		// published.
		s = fmt.Sprintf("A %s, in %s.", b.Weakness.Name, where)
	}
	if gives != "" {
		s += fmt.Sprintf(" In plain terms: a mistake in the software that could let an attacker %s.", gives)
	}
	return s
}

func published(f finding.Finding) (string, string) {
	if f.VulnSummary != "" {
		return f.VulnSummary, "the CVE record"
	}
	if f.Feed == "redhat-vex" && f.Title != "" {
		return f.Title, "Red Hat's security data"
	}
	return "", ""
}

func howAttack(c *brief.Conditions) []string {
	if c == nil {
		return nil
	}
	var out []string
	switch c.AttackVector {
	case "network":
		out = append(out, "It can be attacked over the network; the attacker does not need to be on the machine.")
	case "adjacent":
		out = append(out, "The attacker has to be on the same local network segment.")
	case "local":
		out = append(out, "The attacker must already be able to run something on the system, or get a person there to open a crafted file.")
	case "physical":
		out = append(out, "The attacker needs physical access to the machine.")
	}
	switch c.PrivilegesRequired {
	case "none":
		out = append(out, "No account or login is needed.")
	case "low":
		out = append(out, "An ordinary user account is needed.")
	case "high":
		out = append(out, "An administrator-level account is needed.")
	}
	switch c.UserInteraction {
	case "none":
		out = append(out, "Nobody has to click or open anything for it to work.")
	case "required", "active", "passive":
		out = append(out, "A person has to do something first, such as open a file or follow a link.")
	}
	switch c.Complexity {
	case "low":
		out = append(out, "Once the attacker can reach it, it works reliably.")
	case "high":
		out = append(out, "It only works under particular conditions the attacker cannot fully control.")
	}
	return out
}

func inTheWild(f finding.Finding, b brief.Brief) string {
	var s string
	switch b.Exploited.Level {
	case "active":
		s = "Yes. Attackers are using this flaw in real attacks."
		switch {
		case f.Threat.KEV && f.Threat.EUExploited:
			s += " It is on CISA's list of known exploited vulnerabilities, and the EU Vulnerability Database marks it as exploited (" + f.Threat.EUVDID + ")."
		case f.Threat.KEV:
			s += " It is on CISA's list of known exploited vulnerabilities."
		case f.Threat.EUExploited:
			s += " The EU Vulnerability Database marks it as exploited (" + f.Threat.EUVDID + ")."
		}
	case "poc":
		s = "Not seen in real attacks yet, but working exploit code is public, which makes an attack easy to start."
	default:
		s = "No. No attacks and no public exploit code are known."
	}
	if e := f.Threat.EPSS; e > 0 {
		pct := fmt.Sprintf("%.0f%%", e*100)
		if e < 0.01 {
			pct = "under 1%"
		}
		s += fmt.Sprintf(" A public prediction model (EPSS) puts the chance of attack attempts in the next 30 days at %s.", pct)
	}
	return s
}

func hereLabel(v brief.Verdict) string {
	switch v {
	case brief.VerdictYes:
		return "Yes"
	case brief.VerdictLikely:
		return "Likely"
	case brief.VerdictPossible:
		return "Possibly: not confirmed either way"
	case brief.VerdictUnlikely:
		return "Unlikely"
	case brief.VerdictNo:
		return "No"
	}
	return "Unknown"
}

// why gives the reasons for the decision without the method's vocabulary:
// what pushes it up, what holds it down. A reader told "routine" about a flaw
// with public exploit code deserves to see both sides.
func why(bucket Bucket, f finding.Finding, b brief.Brief, ex *plan.Excluded, hasFix bool) (text string, urgent, holds []string) {
	if bucket == NoAction {
		reason := b.Here.Summary
		if ex != nil && ex.Reason != "" {
			reason = ex.Reason
		}
		s := sentence(strings.TrimPrefix(reason, "No: "))
		if ex != nil && ex.Source != "" && !strings.Contains(strings.ToLower(ex.Source), "krino") {
			s += " Source: " + ex.Source + "."
		}
		return s, nil, []string{s}
	}
	d := b.Decision
	var more, less []string
	switch d.Exploitation.Value {
	case "active":
		more = append(more, "attackers are already using it")
	case "poc":
		more = append(more, "exploit code is public")
		less = append(less, "it has not been seen in real attacks")
	default:
		less = append(less, "no attacks or exploit code are known")
	}
	if f.Threat.KEV {
		more = append(more, "it is on CISA's list of flaws under active attack")
	} else if f.Threat.EUExploited {
		more = append(more, "the EU Vulnerability Database marks it as under active attack")
	}
	if e := f.Threat.EPSS; e >= 0.10 {
		more = append(more, fmt.Sprintf("attack attempts are judged likely (%.0f%% chance in 30 days)", e*100))
	}
	switch d.Automatable.Value {
	case "yes":
		more = append(more, "an attack can be automated and repeated at scale")
	case "no":
		less = append(less, "each attack takes manual effort")
	}
	switch d.TechnicalImpact.Value {
	case "total":
		more = append(more, "a successful attack gives full control of the affected program")
	case "partial":
		less = append(less, "a successful attack gives only limited control")
	}
	switch b.Here.Verdict {
	case brief.VerdictYes, brief.VerdictLikely:
		more = append(more, "it can be reached where it runs")
	case brief.VerdictUnlikely:
		less = append(less, "it is unlikely to be reachable where it runs")
	}
	switch d.MissionImpact.Value {
	case "high":
		more = append(more, "this workload is marked as highly important")
	case "low":
		less = append(less, "this workload is marked as low importance")
	}
	var s string
	if len(more) > 0 {
		s = "What makes it urgent: " + join(more) + "."
	}
	if len(less) > 0 {
		s = strings.TrimSpace(s + " What holds it back: " + join(less) + ".")
	}
	if !hasFix && bucket == Watch {
		s = strings.TrimSpace(s + " There is no fixed version to install yet.")
	}
	for i := range more {
		more[i] = sentence(more[i])
	}
	for i := range less {
		less[i] = sentence(less[i])
	}
	return s, more, less
}

// exposureOf is who can reach the asset, unknown when there is no graph.
func exposureOf(g *asset.Graph, id string) asset.Exposure {
	if g == nil {
		return asset.ExposureUnknown
	}
	return g.EffectiveExposure(id)
}

// exposureWords says who can reach a workload, in words.
func exposureWords(e asset.Exposure) string {
	switch e {
	case asset.ExposureInternet:
		return "reachable from the internet"
	case asset.ExposureCluster:
		return "reachable from inside the cluster only"
	case asset.ExposureNone:
		return "nothing routes traffic to it"
	case asset.ExposureLocal:
		return "reachable from its own node only"
	case asset.ExposureUnknown:
		return ""
	}
	return string(e)
}

// baseStory is what an attacker gets, without the list of things that make
// it worse or better here: the report shows those in full beside it, and the
// brief's one-paragraph story cuts the list at three.
func baseStory(s string) string {
	for _, marker := range []string{" Here that is worse because ", " Contained somewhat: "} {
		if i := strings.Index(s, marker); i > 0 {
			s = s[:i]
		}
	}
	return sentence(s)
}

// assumptions says, in plain words, what Krino had to guess. A decision
// resting on a guess should be easy to spot and easy to correct.
func assumptions(p *plan.Plan) []string {
	var mission, automatable, impact int
	for _, b := range p.Briefs {
		if b.NotAffected != nil {
			continue
		}
		if b.Decision.MissionImpact.Assumed {
			mission++
		}
		if b.Decision.Automatable.Assumed {
			automatable++
		}
		if b.Decision.TechnicalImpact.Assumed {
			impact++
		}
	}
	var out []string
	if mission > 0 {
		out = append(out, fmt.Sprintf("How much each workload matters to your organisation was not stated, so it was assumed to be medium (%s). To set it, label the workload krino.dev/mission=low, medium or high, or pass --mission. It can move a decision up or down.", plural(mission, "finding", "findings")))
	}
	if automatable > 0 {
		out = append(out, fmt.Sprintf("For %s nothing published says whether an attack can be automated, so Krino assumed it can.", plural(automatable, "finding", "findings")))
	}
	if impact > 0 {
		out = append(out, fmt.Sprintf("For %s nothing published says how much control an attack gives, so Krino assumed full control.", plural(impact, "finding", "findings")))
	}
	return out
}

// hereText is the detail behind the exploitable-here verdict, without
// repeating the verdict the label already gives.
func hereText(e brief.Exploitable) string {
	if e.Verdict == brief.VerdictPossible {
		var unknown []string
		for _, c := range e.Checks {
			if c.Result == "unknown" {
				unknown = append(unknown, c.Name)
			}
		}
		if len(unknown) == 0 {
			return ""
		}
		return "Not yet known: " + join(unknown) + "."
	}
	s := e.Summary
	if i := strings.Index(s, ": "); i > 0 && i < 30 {
		s = s[i+2:]
	}
	return sentence(s)
}

func whatToDo(bucket Bucket, f finding.Finding, b brief.Brief, act *plan.Action, hasFix bool) (do, until string) {
	if bucket == NoAction {
		return "Nothing. Krino will raise it again if the facts that make it harmless here change.", ""
	}
	if act != nil {
		do = sentence(act.Title)
	}
	if hasFix {
		if do == "" && f.Package != nil {
			do = fmt.Sprintf("Update %s to %s or later.", f.Package.Name, f.FixedVersion)
		}
		if f.Package != nil && isOS(f.Package.Type) {
			do += " The fix comes from the operating system's vendor for the release line the image already uses, so it is an update within that line and not a move to a new major release."
		}
	} else {
		if st := vendorState(f.FixState); st != "" {
			do = strings.TrimSpace(do + " " + st + ".")
		}
		if do == "" {
			do = "No fixed version is published yet."
		}
	}
	if bucket == FixNow || bucket == FixSoon || !hasFix {
		until = protection(b.Weakness.Class)
	}
	return do, until
}

// protection is what reduces the risk while the flaw is still there. It is
// general advice for the kind of flaw, never a claim that it is enough.
func protection(c brief.Class) string {
	term := map[brief.Class]string{
		brief.ClassCodeExecution: "Remote code execution", brief.ClassCommandInjection: "Remote code execution",
		brief.ClassMemoryCorruption: "Remote code execution", brief.ClassBackdoor: "Supply-chain compromise",
		brief.ClassPrototype: "Remote code execution", brief.ClassInjection: "Remote code execution",
		brief.ClassMemoryRead: "Information disclosure", brief.ClassInfoDisclosure: "Information disclosure",
		brief.ClassCrypto: "Information disclosure", brief.ClassCertificate: "Information disclosure",
		brief.ClassDenialOfService: "Denial of service",
		brief.ClassSQLInjection:    "Data corruption",
		brief.ClassPathTraversal:   "Arbitrary file access", brief.ClassXXE: "Arbitrary file access",
		brief.ClassAuthBypass: "Authentication bypass", brief.ClassAuthorization: "Authorization bypass",
		brief.ClassPrivilege: "Privilege escalation", brief.ClassRace: "Privilege escalation",
		brief.ClassCredentials: "Credential exposure",
	}[c]
	if term == "" {
		return ""
	}
	for _, g := range brief.Glossary() {
		if g.Term == term {
			return g.Protection
		}
	}
	return ""
}

func vendorState(s finding.FixState) string {
	switch s {
	case finding.FixStateWontFix:
		return "The vendor has said it will not fix this in this product version"
	case finding.FixStateDeferred:
		return "The vendor has postponed the fix"
	case finding.FixStateNotFixed:
		return "The vendor confirms the flaw but has not released a fix"
	case finding.FixStateUnderAnalysis:
		return "The vendor is still investigating whether this product is affected"
	}
	return ""
}

func evidence(f finding.Finding, b brief.Brief) Evidence {
	e := Evidence{
		Severity: string(f.Severity), CVSS: f.Threat.CVSSBase, CVSSVector: firstOr([]string{f.Threat.CVSSVector, f.Threat.CVSSv4Vector}, ""),
		EPSS: f.Threat.EPSS, KEV: f.Threat.KEV, Weaknesses: f.Weaknesses, ExploitRefs: f.Threat.ExploitRefs,
		Decision: b.Decision.Outcome.Label(), Table: b.Decision.Table,
	}
	if e.CVSSVector == "" {
		e.CVSSVector = f.Threat.CVSSv4Vector
	}
	if f.ID != "" && f.ID != f.RuleID {
		e.Advisories = append(e.Advisories, f.ID)
	}
	if f.Feed != "" {
		e.DataSources = append(e.DataSources, f.Feed)
	}
	in := func(name string, i ssvc.Input) {
		if i.Value == "" {
			return
		}
		s := name + ": " + i.Value
		if i.Assumed {
			s += " (assumed)"
		}
		if i.Source != "" {
			s += ", from " + i.Source
		}
		e.DecisionWith = append(e.DecisionWith, s)
	}
	in("exploitation", b.Decision.Exploitation)
	in("automatable", b.Decision.Automatable)
	in("technical impact", b.Decision.TechnicalImpact)
	in("mission and well-being", b.Decision.MissionImpact)
	if strings.HasPrefix(f.RuleID, "CVE-") {
		e.Record = "https://www.cve.org/CVERecord?id=" + f.RuleID
	}
	return e
}

func summarize(r *Report) (string, []string) {
	c := r.Counts
	n := func(b Bucket) int { return c.ByBucket[b] }
	if c.Vulnerabilities == 0 {
		head := fmt.Sprintf("%s: no known vulnerabilities found", r.Scope)
		if len(r.Gaps) > 0 {
			return head, []string{"Nothing was found, but part of the scan could not be read, so this is not a clean result. What was not read is unknown, not safe."}
		}
		return head, []string{"Nothing in the vulnerability data Krino has matches what is installed."}
	}
	// Kernel headers in an image match every kernel advisory there is, and
	// none of them is the image's to fix. Thousands of those in the
	// headline would bury the ones that matter, so they are said separately.
	kernel := 0
	for _, v := range r.Vulns {
		if v.Bucket == NoAction && strings.Contains(v.Why, "host's kernel") {
			kernel++
		}
	}
	if kernel < 50 {
		kernel = 0
	}
	head := fmt.Sprintf("%s: %s found", r.Scope, plural(c.Vulnerabilities-kernel, "known vulnerability", "known vulnerabilities"))

	var t []string
	var rest []string
	if n(Routine) > 0 {
		rest = append(rest, fmt.Sprintf("%d can wait for a routine update", n(Routine)))
	}
	if n(Watch) > 0 {
		rest = append(rest, fmt.Sprintf("%d have no fix yet and only need watching", n(Watch)))
	}
	if n(NoAction)-kernel > 0 {
		rest = append(rest, fmt.Sprintf("%d need no action here", n(NoAction)-kernel))
	}
	switch urgent := n(FixNow) + n(FixSoon); {
	case urgent == 0 && len(rest) > 0:
		t = append(t, "Nothing here needs emergency work: "+join(rest)+".")
	case urgent == 0:
		t = append(t, "Nothing here needs emergency work.")
	default:
		var first []string
		if n(FixNow) > 0 {
			first = append(first, fmt.Sprintf("%d %s dealing with now", n(FixNow), needs(n(FixNow))))
		}
		if n(FixSoon) > 0 {
			first = append(first, fmt.Sprintf("%d %s fixing soon", n(FixSoon), needs(n(FixSoon))))
		}
		s := upperFirst(join(first)) + "."
		if len(rest) > 0 {
			s += " Of the rest, " + join(rest) + "."
		}
		t = append(t, s)
	}
	if c.ExploitedNow > 0 {
		t = append(t, fmt.Sprintf("Attackers are known to be using %s right now.", plural(c.ExploitedNow, "of these", "of these")))
	}
	if kernel > 0 {
		t = append(t, fmt.Sprintf("A further %d are in Linux kernel headers installed in the image. A container runs on its host's kernel, so those are the host's to fix, and they are listed as needing no action here.", kernel))
	}
	for _, f := range r.Fixes {
		if f.NoFix || f.Closes == 0 {
			continue
		}
		t = append(t, fmt.Sprintf("The most useful single change: %s It removes %s.", f.Title, plural(f.Closes, "vulnerability", "vulnerabilities")))
		break
	}
	for _, s := range r.Sources {
		attack := strings.HasPrefix(s.Name, "cisa-kev") || strings.HasPrefix(s.Name, "epss") || strings.HasPrefix(s.Name, "euvd")
		if s.Problem == "" && s.Saved && attack && !s.Updated.IsZero() {
			// Used, and said: a list of what is under attack that is some
			// days old cannot name what has come under attack since.
			if days := int(r.GeneratedAt.Sub(s.Updated).Hours() / 24); days >= 3 {
				t = append(t, fmt.Sprintf("Attack data from %s came from a copy saved by an earlier scan, and is %d days old. Attacks reported since are not in it, so urgency may be understated.", s.Name, days))
			}
		}
		if s.Problem != "" && attack {
			t = append(t, fmt.Sprintf("Attack data from %s could not be used (%s), so urgency may be understated.", s.Name, s.Problem))
		}
	}
	if len(r.Gaps) > 0 {
		t = append(t, fmt.Sprintf("%s could not be fully checked. What was not read is unknown, not safe.", upperFirst(plural(len(r.Gaps), "part of the scan", "parts of the scan"))))
	}
	return head, t
}

// --- small helpers ---

func isOS(t string) bool { return t == "deb" || t == "apk" || t == "rpm" }

func targetName(a *asset.Asset, id string) string {
	if a == nil {
		return id
	}
	if a.Source.Reference != "" {
		return a.Source.Reference
	}
	if a.Name != "" {
		return a.Name
	}
	return id
}

func verdictRank(v brief.Verdict) int {
	switch v {
	case brief.VerdictYes:
		return 5
	case brief.VerdictLikely:
		return 4
	case brief.VerdictPossible:
		return 3
	case brief.VerdictUnlikely:
		return 2
	case brief.VerdictNo:
		return 1
	}
	return 0
}

func exploitRank(l string) int {
	switch l {
	case "active":
		return 3
	case "poc":
		return 2
	}
	return 1
}

// sentence makes a fragment read as a sentence: capital first, full stop last.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	r := []rune(s)
	if r[0] >= 'a' && r[0] <= 'z' {
		r[0] -= 'a' - 'A'
	}
	s = string(r)
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "!") && !strings.HasSuffix(s, "?") {
		s += "."
	}
	return s
}

func article(s string) string {
	if s != "" && strings.ContainsRune("aeiouAEIOU", rune(s[0])) {
		return "An"
	}
	return "A"
}

func upperFirst(s string) string {
	r := []rune(s)
	if len(r) > 0 && r[0] >= 'a' && r[0] <= 'z' {
		r[0] -= 'a' - 'A'
	}
	return string(r)
}

// wildShort is the exploitation status as one short sentence.
func wildShort(level string) string {
	switch level {
	case "active":
		return "Attackers are using it now."
	case "poc":
		return "Exploit code for it is public."
	}
	return ""
}

func join(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func needs(n int) string {
	if n == 1 {
		return "needs"
	}
	return "need"
}

func firstOr(in []string, d string) string {
	for _, s := range in {
		if s != "" {
			return s
		}
	}
	return d
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}

// privateNames collects every name in the scan that is the customer's own.
func privateNames(g *asset.Graph) []privateName {
	var out []privateName
	seen := map[string]bool{}
	add := func(kind, name string) {
		name = strings.TrimSpace(name)
		if len(name) < 2 || seen[name] || commonName[strings.ToLower(name)] {
			return
		}
		seen[name] = true
		out = append(out, privateName{kind, name})
	}
	for i := range g.Assets {
		a := &g.Assets[i]
		kind := "workload"
		if a.Kind == asset.KindContainerImage {
			kind = "image"
		}
		add(kind, a.Name)
		add(kind, targetName(a, a.ID))
		for _, ref := range []string{a.Source.Reference, a.Name} {
			if ref == "" {
				continue
			}
			add("image", ref)
			// The registry and the repository are private on their own
			// too: an image reference cut short still says whose it is.
			repo := ref
			if i := strings.Index(repo, "@"); i >= 0 {
				repo = repo[:i]
			}
			if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
				repo = repo[:i]
			}
			if strings.Contains(repo, "/") {
				add("image", repo)
				if host := repo[:strings.Index(repo, "/")]; strings.ContainsAny(host, ".:") {
					add("registry", host)
				}
			}
		}
		w := a.Workload
		if w == nil {
			continue
		}
		if w.Name != "" {
			add("workload", strings.Trim(w.Namespace+"/"+w.Name, "/"))
			add("workload", w.Name)
		}
		add("namespace", w.Namespace)
		add("cluster", w.Cluster)
		add("node", w.Node)
		add("service account", w.ServiceAccount)
		if w.Identity != nil {
			add("service account", w.Identity.ServiceAccount)
		}
		for _, x := range w.Secrets {
			add("secret", x)
		}
		for _, x := range w.HostPath {
			add("directory", x)
		}
	}
	return out
}

// commonName lists names that are the platform's, not the customer's, and
// ordinary words that would be mangled out of sentences for no gain.
var commonName = map[string]bool{
	"default": true, "root": true, "kube-system": true, "kube-public": true, "kube-node-lease": true,
	"openshift": true, "linux": true, "latest": true,
}
