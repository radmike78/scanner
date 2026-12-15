// Package brief explains one vulnerability in the terms a plan of attack
// needs: what kind of flaw it is, whether it can be exploited here, and what
// an attacker would get if it were.
//
// A scanner says "CVE-2024-1234, libfoo 1.2, high". That answers none of the
// questions a person deciding what to do first actually has. Each section
// below answers one of them, from evidence, and says where the evidence came
// from — and where there was none, says that instead of guessing in the
// reassuring direction.
package brief

import (
	"fmt"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/ssvc"
)

// MissionLabel is the label or annotation that tells Krino how much a
// workload matters. Only the organisation can answer that question.
const MissionLabel = "krino.dev/mission"

// Brief is the explanation of one finding.
type Brief struct {
	Key     string `json:"key"`
	RuleID  string `json:"rule_id"`
	Package string `json:"package,omitempty"`
	Asset   string `json:"asset"`

	Weakness   Weakness      `json:"weakness"`
	Conditions *Conditions   `json:"attack_conditions,omitempty"`
	Exploited  Exploited     `json:"exploited_anywhere"`
	Here       Exploitable   `json:"exploitable_here"`
	Impact     Impact        `json:"if_exploited"`
	Decision   ssvc.Decision `json:"ssvc"`

	// NotAffected is set when the brief establishes that the finding does not
	// apply here. It is VEX-shaped so the plan can publish it as is.
	NotAffected *finding.VEX `json:"not_affected,omitempty"`
}

// Weakness says what kind of flaw it is.
type Weakness struct {
	CWEs  []string `json:"cwes,omitempty"`
	Class Class    `json:"class"`
	Name  string   `json:"name"`
	// Basis is the CWE the class came from, or "CVSS impact" when it was
	// inferred, or empty when nothing was known.
	Basis string `json:"basis,omitempty"`
}

// Exploited is the answer to "is anyone exploiting this anywhere".
type Exploited struct {
	Level   string   `json:"level"` // active, poc, none
	Summary string   `json:"summary"`
	Sources []string `json:"sources,omitempty"`
	EPSS    float64  `json:"epss,omitempty"`
}

// Verdict is the answer to "can it be exploited here".
type Verdict string

const (
	VerdictYes      Verdict = "yes"
	VerdictLikely   Verdict = "likely"
	VerdictPossible Verdict = "possible"
	VerdictUnlikely Verdict = "unlikely"
	VerdictNo       Verdict = "no"
)

// Check is one piece of evidence for or against exploitability here.
type Check struct {
	Name   string `json:"name"`
	Result string `json:"result"` // met, not_met, unknown
	Detail string `json:"detail"`
}

// Exploitable is the local verdict with the checks behind it.
type Exploitable struct {
	Verdict Verdict `json:"verdict"`
	Summary string  `json:"summary"`
	Checks  []Check `json:"checks"`
}

// Impact is the answer to "what happens if it is exploited".
type Impact struct {
	// Gives is what the flaw itself hands an attacker.
	Gives string `json:"gives"`
	// As is the identity the attacker would act as.
	As string `json:"as,omitempty"`
	// Amplifiers are facts about this deployment that make it worse.
	Amplifiers []string `json:"amplifiers,omitempty"`
	// Limits are facts that make it better.
	Limits []string `json:"limits,omitempty"`
	// Story is the whole answer in a sentence or two.
	Story string `json:"story"`
	// CIA is the CVSS confidentiality/integrity/availability impact.
	CIA string `json:"cia,omitempty"`
}

// Options carry what the organisation knows that the data does not.
type Options struct {
	// Mission is the default mission and well-being impact when a workload
	// is not labelled: low, medium or high. Empty leaves it assumed.
	Mission string
}

// Build writes the brief for one finding. g may be nil.
func Build(f finding.Finding, g *asset.Graph, opt Options) Brief {
	var a *asset.Asset
	var related []*asset.Asset
	if g != nil {
		idx := g.ByID()
		a = idx[f.Asset]
		related = append(related, g.Descendants(f.Asset)...)
	}
	b := Brief{Key: f.Key(), RuleID: f.RuleID, Asset: f.Asset}
	if f.Package != nil {
		b.Package = f.Package.Name + " " + f.Package.Version
	}
	if c, ok := ParseConditions(f.Threat.CVSSVector); ok {
		b.Conditions = &c
	} else if c, ok := ParseConditions(f.Threat.CVSSv4Vector); ok {
		b.Conditions = &c
	}

	b.Weakness = weakness(f, b.Conditions)
	exposure := asset.ExposureUnknown
	if g != nil {
		exposure = g.EffectiveExposure(f.Asset)
	}
	workloads := workloadsOf(a, related)

	info := classes[b.Weakness.Class]
	mission, source := missionFor(a, related, opt)
	b.Decision = ssvc.Decide(f, ssvc.Context{
		Mission: mission, MissionSource: source,
		WeaknessTotal: info.Total, WeaknessClass: info.Name,
	})
	b.Exploited = exploited(f, b.Decision.Exploitation)
	b.Here = exploitable(f, a, b.Conditions, exposure, b.Exploited)
	b.Impact = impact(f, a, b.Weakness, b.Conditions, workloads, exposure)

	if b.Here.Verdict == VerdictNo {
		b.NotAffected = notAffected(f, b.Here)
	}
	return b
}

func weakness(f finding.Finding, c *Conditions) Weakness {
	w := Weakness{CWEs: f.Weaknesses}
	if f.Category == finding.CategorySupplyChain {
		w.Class, w.Name, w.Basis = ClassBackdoor, "malicious package", "malicious-package record"
		return w
	}
	cl, from := Classify(f.Weaknesses)
	if cl != ClassUnknown {
		w.Class, w.Name, w.Basis = cl, classes[cl].Name, from
		return w
	}
	// No usable CWE: describe the flaw by what CVSS says it does, which is
	// coarser but still an answer.
	if c != nil {
		switch {
		case c.Confidentiality == "high" && c.Integrity == "high":
			w.Class, w.Name = ClassCodeExecution, "flaw giving broad control"
		case c.Integrity == "high":
			w.Class, w.Name = ClassInjection, "flaw allowing data to be changed"
		case c.Confidentiality == "high":
			w.Class, w.Name = ClassInfoDisclosure, "flaw exposing data"
		case c.Availability == "high":
			w.Class, w.Name = ClassDenialOfService, "flaw that can stop the service"
		}
		if w.Name != "" {
			w.Basis = "CVSS impact"
			if w.Class == ClassCodeExecution {
				// Inferred from C:H/I:H only: not strong enough to call it
				// code execution in the SSVC sense.
				w.Class = ClassUnknown
			}
			return w
		}
	}
	w.Class, w.Name = ClassUnknown, "unclassified flaw"
	return w
}

func exploited(f finding.Finding, in ssvc.Input) Exploited {
	e := Exploited{Level: in.Value, Sources: []string{in.Source}, EPSS: f.Threat.EPSS}
	switch in.Value {
	case "active":
		e.Summary = "Yes: attackers are using it"
	case "poc":
		e.Summary = "A public exploit exists; no confirmed attacks"
	default:
		e.Summary = "No known exploitation or public exploit"
	}
	if f.Threat.EPSS > 0 {
		e.Summary += fmt.Sprintf("; EPSS gives a %.0f%% chance of exploitation attempts in the next 30 days", f.Threat.EPSS*100)
	}
	for _, u := range f.Threat.ExploitRefs {
		if !strings.Contains(in.Source, u) {
			e.Sources = append(e.Sources, "exploit reference: "+u)
		}
	}
	return e
}

// kernelPackages ship kernel code or kernel headers. A container runs on the
// host's kernel, so kernel flaws found in an image's packages are not
// exploitable through that image — they are the node's problem, and scanners
// that report them per image multiply one node finding by every image.
func kernelPackage(name string) bool {
	switch {
	case name == "linux-libc-dev", name == "kernel", name == "kernel-headers", name == "kernel-core",
		name == "kernel-modules", name == "linux-firmware", name == "kernel-tools":
		return true
	case strings.HasPrefix(name, "linux-image-"), strings.HasPrefix(name, "linux-headers-"),
		strings.HasPrefix(name, "linux-modules-"), strings.HasPrefix(name, "linux-kbuild-"):
		return true
	}
	return false
}

func containerKind(a *asset.Asset) bool {
	return a != nil && (a.Kind == asset.KindContainerImage || a.Kind == asset.KindRunningContainer)
}

func exploitable(f finding.Finding, a *asset.Asset, c *Conditions, exposure asset.Exposure, ex Exploited) Exploitable {
	var checks []Check
	add := func(name, result, detail string) {
		checks = append(checks, Check{Name: name, Result: result, Detail: detail})
	}
	hardNo := ""

	// 1. Is the vulnerable code there, and does it run?
	codeReached := false
	canExclude := a != nil && !a.Partial && len(a.Gaps) == 0 && (f.VEX == nil || f.SupportsExclusion())
	switch {
	case canExclude && f.Package != nil && kernelPackage(f.Package.Name) && containerKind(a):
		add("vulnerable code", "not_met", "this package carries kernel code or headers; a container runs on the host's kernel, so this flaw is the node's to fix, not this image's")
		hardNo = "kernel package in a container image"
	case canExclude && f.StaticAbsence():
		add("vulnerable code", "not_met", f.Code.Detail)
		hardNo = "vulnerable code not in the program"
	case f.Reachability == finding.ReachabilityExposed || f.Reachability == finding.ReachabilityExecuted:
		add("vulnerable code", "met", "observed running ("+string(f.Reachability)+")")
		codeReached = true
	case f.Reachability == finding.ReachabilityLoaded:
		add("vulnerable code", "met", "observed loaded into a running process")
		codeReached = true
	case f.Code != nil && f.Code.Verdict == finding.CodePresent:
		add("vulnerable code", "met", f.Code.Detail)
		codeReached = true
	case f.Reachability == finding.ReachabilityInstalled:
		add("vulnerable code", "not_met", "a runtime agent watched this workload and never saw this package's files used")
	default:
		add("vulnerable code", "unknown", "installed; not yet observed running, and no static check exists for this package type")
	}

	// 2. Can an attacker reach it the way the flaw requires?
	networkOK, foothold := "unknown", false
	if c != nil {
		switch c.AttackVector {
		case "network":
			switch {
			case exposure == asset.ExposureInternet:
				add("attack path", "met", "needs network access, and a workload running this is reachable from the internet")
				networkOK = "met"
			case exposure == asset.ExposureCluster:
				add("attack path", "met", "needs network access, and a workload running this is reachable inside the cluster")
				networkOK = "met"
			case exposure == asset.ExposureNone || exposure == asset.ExposureLocal:
				if c.UserInteraction != "none" {
					add("attack path", "unknown", "nothing running this is reachable from outside, but the flaw is triggered by data the program fetches or is given, so it may still be reached")
				} else {
					add("attack path", "not_met", "needs network access, and no workload running this is reachable from outside its node")
					networkOK = "not_met"
				}
			default:
				detail := "needs network access; how this image is deployed is not known to Krino"
				if a != nil && a.Config != nil && len(a.Config.ExposedPorts) > 0 {
					detail += " (the image declares " + strings.Join(a.Config.ExposedPorts, ", ") + ")"
				} else if a != nil && a.Config != nil {
					detail += " (the image declares no ports)"
				}
				add("attack path", "unknown", detail)
			}
		case "adjacent":
			add("attack path", "unknown", "needs access to the same network segment, which in a cluster can mean any pod on the node's network")
		case "local":
			add("attack path", "not_met", "needs an attacker who can already run code or log in where this runs: a second step after a foothold, not a way in")
			foothold = true
		case "physical":
			// Ranked down, never excluded: this rests on a CVSS vector someone
			// else scored, and a published "not affected" needs evidence
			// Krino can show, not an opinion it is relaying.
			add("attack path", "not_met", "the CVSS vector says it needs physical access to the machine")
		}
		switch c.PrivilegesRequired {
		case "none":
			add("privileges needed", "met", "no account or credentials needed")
		case "low":
			add("privileges needed", "unknown", "needs a low-privileged account in the affected program")
		case "high":
			add("privileges needed", "not_met", "needs an administrative account in the affected program")
		}
		if c.UserInteraction != "none" && c.UserInteraction != "" {
			add("user action", "unknown", "needs a person to do something, such as open a file or follow a link")
		}
		if c.Complexity == "high" {
			add("attack conditions", "unknown", "succeeds only under conditions the attacker does not control")
		}
	} else {
		add("attack path", "unknown", "no CVSS vector, so the conditions the attack needs are not known")
	}

	e := Exploitable{Checks: checks}
	met := func(name string) bool {
		for _, ch := range checks {
			if ch.Name == name {
				return ch.Result == "met"
			}
		}
		return false
	}
	notMet := func(name string) bool {
		for _, ch := range checks {
			if ch.Name == name && ch.Result == "not_met" {
				return true
			}
		}
		return false
	}

	switch {
	case hardNo != "":
		e.Verdict = VerdictNo
	case notMet("vulnerable code") || networkOK == "not_met" || notMet("privileges needed"):
		e.Verdict = VerdictUnlikely
	case foothold:
		e.Verdict = VerdictUnlikely
	case codeReached && networkOK == "met" && met("privileges needed") && c != nil && c.UserInteraction == "none":
		e.Verdict = VerdictYes
		if c.Complexity == "high" {
			e.Verdict = VerdictLikely
		}
	case codeReached && networkOK == "met":
		e.Verdict = VerdictLikely
	case ex.Level == "active" && (networkOK == "met" || codeReached):
		e.Verdict = VerdictLikely
	default:
		e.Verdict = VerdictPossible
	}
	e.Summary = summarize(e, hardNo, foothold)
	return e
}

func summarize(e Exploitable, hardNo string, foothold bool) string {
	switch e.Verdict {
	case VerdictNo:
		return "No: " + hardNo
	case VerdictYes:
		return "Yes: the vulnerable code runs and an attacker can reach it the way the flaw requires"
	case VerdictLikely:
		return "Likely: the vulnerable code is present and reachable; not every condition could be confirmed"
	case VerdictUnlikely:
		if foothold {
			return "Unlikely as a way in: it needs an attacker already inside, but it can be the second step after one"
		}
		return "Unlikely: a condition the attack needs is not met here"
	}
	var unknown []string
	for _, c := range e.Checks {
		if c.Result == "unknown" {
			unknown = append(unknown, c.Name)
		}
	}
	return "Possible: not confirmed either way (" + strings.Join(unknown, ", ") + " unknown)"
}

func notAffected(f finding.Finding, e Exploitable) *finding.VEX {
	v := &finding.VEX{Status: finding.VEXNotAffected, Source: "krino plan"}
	for _, c := range e.Checks {
		if c.Result == "not_met" {
			v.Statement = c.Detail
			break
		}
	}
	switch {
	case f.Code != nil && f.Code.Verdict == finding.CodeAbsent:
		v.Justification = "vulnerable_code_not_present"
		v.Source = "krino static analysis"
	case f.Package != nil && kernelPackage(f.Package.Name):
		v.Justification = "vulnerable_code_not_in_execute_path"
	default:
		v.Justification = "vulnerable_code_cannot_be_controlled_by_adversary"
	}
	return v
}

func workloadsOf(a *asset.Asset, related []*asset.Asset) []*asset.Workload {
	var out []*asset.Workload
	if a != nil && a.Workload != nil {
		out = append(out, a.Workload)
	}
	for _, r := range related {
		if r.Workload != nil {
			out = append(out, r.Workload)
		}
	}
	return out
}

func missionFor(a *asset.Asset, related []*asset.Asset, opt Options) (string, string) {
	best, from := "", ""
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	for _, x := range append([]*asset.Asset{a}, related...) {
		if x == nil {
			continue
		}
		v := strings.ToLower(x.Labels[MissionLabel])
		if rank[v] > rank[best] {
			best, from = v, MissionLabel+" on "+x.Name
		}
	}
	if best != "" {
		return best, from
	}
	if opt.Mission != "" {
		return opt.Mission, "--mission"
	}
	return "", ""
}

// root reports whether the image runs as root. An image that sets no user
// runs as root, which is the default nobody chose.
func root(a *asset.Asset) (bool, string) {
	if a == nil {
		return false, ""
	}
	u := strings.TrimSpace(a.User)
	name, _, _ := strings.Cut(u, ":")
	switch name {
	case "":
		return true, "root (the image sets no user, so it runs as root)"
	case "0", "root":
		return true, "root"
	}
	return false, "user " + u
}

func impact(f finding.Finding, a *asset.Asset, w Weakness, c *Conditions, workloads []*asset.Workload, exposure asset.Exposure) Impact {
	im := Impact{}
	info, ok := classes[w.Class]
	switch {
	case ok:
		im.Gives = info.Gives
	case c != nil && c.Availability == "high" && c.Confidentiality != "high" && c.Integrity != "high":
		im.Gives = "disrupt or stop the service"
	case c != nil:
		var parts []string
		if c.Confidentiality == "high" {
			parts = append(parts, "read data they should not")
		}
		if c.Integrity == "high" {
			parts = append(parts, "change data or behaviour")
		}
		if c.Availability == "high" {
			parts = append(parts, "stop the service")
		}
		if len(parts) == 0 {
			parts = append(parts, "cause limited harm")
		}
		im.Gives = strings.Join(parts, ", ")
	default:
		im.Gives = "do something the advisory does not describe in enough detail to say"
	}
	if c != nil {
		im.CIA = fmt.Sprintf("confidentiality %s, integrity %s, availability %s", c.Confidentiality, c.Integrity, c.Availability)
	}

	isRoot, as := root(a)
	// Where the image is deployed, the pod spec decides: it can override the
	// image's user either way. Any deployment that runs it as root makes the
	// worst case root; if every deployment overrides to a non-root user, the
	// image's default no longer applies.
	if len(workloads) > 0 {
		anyRoot, overridden, uid := false, 0, ""
		for _, wl := range workloads {
			switch {
			case wl.RunAsRoot:
				anyRoot = true
			case wl.RunAsUser != "" && wl.RunAsUser != "0":
				overridden++
				uid = wl.RunAsUser
			case wl.RunAsNonRoot:
				overridden++
			}
		}
		switch {
		case anyRoot:
			isRoot = true
			if !strings.HasPrefix(as, "root") {
				as = "root (a deployment runs it as root)"
			}
		case overridden == len(workloads) && uid != "":
			isRoot, as = false, "user "+uid+" (set by the pod spec)"
		case overridden == len(workloads):
			isRoot, as = false, "a non-root user (the pod spec requires it)"
		}
	}
	im.As = as
	takesControl := w.Class == ClassCodeExecution || w.Class == ClassCommandInjection || w.Class == ClassBackdoor ||
		w.Class == ClassMemoryCorruption || w.Class == ClassPrivilege

	if isRoot && takesControl {
		im.Amplifiers = append(im.Amplifiers, "the program runs as root, so code an attacker runs has full control of the container")
	}
	if a != nil && a.Facts != nil && takesControl {
		fx := a.Facts
		if len(fx.Shells) > 0 {
			im.Amplifiers = append(im.Amplifiers, "a shell ("+fx.Shells[0]+") is there to run further commands")
		}
		if len(fx.PackageManagers) > 0 {
			im.Amplifiers = append(im.Amplifiers, "a package manager ("+base(fx.PackageManagers[0])+") can install attack tools")
		}
		if len(fx.NetworkTools) > 0 {
			im.Amplifiers = append(im.Amplifiers, base(fx.NetworkTools[0])+" can download payloads and send data out")
		}
		if !isRoot && len(fx.Setuid) > 0 {
			im.Amplifiers = append(im.Amplifiers, fmt.Sprintf("%d setuid program(s) offer a route to root", len(fx.Setuid)))
		}
		if len(fx.Shells) == 0 && len(fx.PackageManagers) == 0 {
			im.Limits = append(im.Limits, "no shell or package manager in the usual places, which limits what an attacker can do next")
		}
	}
	if !isRoot && a != nil && takesControl {
		im.Limits = append(im.Limits, "the program runs as "+as+", not root")
	}

	if exposure == asset.ExposureInternet {
		im.Amplifiers = append(im.Amplifiers, "reachable from the internet")
	}
	for _, wl := range workloads {
		where := wl.Namespace + "/" + wl.Name
		if wl.Privileged {
			im.Amplifiers = append(im.Amplifiers, where+" is privileged: control of the container is control of the node")
		}
		if wl.HostPID || wl.HostNetwork {
			im.Amplifiers = append(im.Amplifiers, where+" shares the node's process or network namespace")
		}
		if len(wl.HostPath) > 0 {
			im.Amplifiers = append(im.Amplifiers, where+" mounts node directories ("+strings.Join(wl.HostPath, ", ")+")")
		}
		for _, cap := range wl.AddedCapabilities {
			if cap == "SYS_ADMIN" || cap == "NET_ADMIN" || cap == "SYS_PTRACE" || cap == "ALL" {
				im.Amplifiers = append(im.Amplifiers, where+" adds the "+cap+" capability")
			}
		}
		if len(wl.Secrets) > 0 && (takesControl || w.Class == ClassPathTraversal || w.Class == ClassMemoryRead || w.Class == ClassInfoDisclosure) {
			im.Amplifiers = append(im.Amplifiers, fmt.Sprintf("%s can read %d secret(s): %s", where, len(wl.Secrets), strings.Join(first(wl.Secrets, 3), ", ")))
		}
		if id := wl.Identity; id != nil && id.Known && takesControl && len(id.Risks) > 0 {
			if id.TokenMounted {
				for _, r := range id.Risks {
					im.Amplifiers = append(im.Amplifiers, "its service account "+id.ServiceAccount+" "+r)
				}
			} else {
				im.Limits = append(im.Limits, "service account "+id.ServiceAccount+" holds strong permissions, but its token is not mounted in "+where+", so code running there cannot use them")
			}
		}
	}
	im.Story = story(im, takesControl)
	return im
}

func story(im Impact, control bool) string {
	s := "An attacker could " + im.Gives
	if control && im.As != "" {
		s += ", as " + im.As
	}
	s += "."
	if len(im.Amplifiers) > 0 {
		s += " Here that is worse because " + strings.Join(first(im.Amplifiers, 3), "; ") + "."
	}
	if len(im.Limits) > 0 && len(im.Amplifiers) == 0 {
		s += " Contained somewhat: " + strings.Join(im.Limits, "; ") + "."
	}
	return s
}

func first(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string{}, in[:n]...), fmt.Sprintf("and %d more", len(in)-n))
}

func base(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
