package report

import (
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/remediate"
)

// Support is an optional, signed extension to the exact vendor version on a
// finding review. A scanner proposal or first affected-range boundary cannot
// supply this assertion.
type Support struct {
	Method string            `json:"method"`
	Until  time.Time         `json:"supported_until"`
	Input  *plan.SourceInput `json:"preview_input,omitempty"`
}

// Correction is read-time advice. It is never a job request or permission.
type Correction struct {
	remediate.Recipe
	Package   string     `json:"package"`
	Installed string     `json:"installed"`
	Ecosystem string     `json:"ecosystem"`
	Status    string     `json:"status"`
	Basis     string     `json:"basis"`
	Target    string     `json:"target,omitempty"`
	Protect   string     `json:"protect"`
	Recovery  string     `json:"recovery"`
	Edit      *plan.Edit `json:"preview,omitempty"`
}

func technology(f *Instance) (string, string) {
	if f.Package != nil {
		return f.Package.Ecosystem, f.Component
	}
	// Exact upstream coordinates are already parsed by observedPackage.
	if a := f.Response.PackageMatch; a != nil {
		kind, _, _ := strings.Cut(f.Component, ":")
		return kind, a.Name
	}
	if t, r, ok := strings.Cut(f.Component, ":"); ok && strings.HasSuffix(r, ":"+f.Installed) && f.Installed != "" && slices.Contains([]string{"python", "npm", "java", "golang", "cargo", "gem", "nuget", "rpm", "deb", "apk"}, t) {
		if n := strings.TrimSuffix(r, ":"+f.Installed); n != "" {
			return t, n
		}
	}
	return "unknown", f.Component
}

func (p *Portfolio) correction(f *Instance, now time.Time, rec Record, stale bool) *Correction {
	o := f.Response
	r := o.Review
	eco, name := technology(f)
	transitive := r != nil && r.Dependency == "transitive"
	c := &Correction{Package: name, Installed: f.Installed, Ecosystem: eco, Recipe: remediate.RecipeFor(eco, transitive), Status: "No supported target established", Basis: "A scanner proposal alone cannot establish vendor support.", Recovery: "Retain the original artifact and configuration. Rehearse restoring both and verify the original transactions. Restore persistent data separately if required."}
	if strings.HasPrefix(f.Asset, "sha256:") {
		c.Recovery += " Original image " + f.Asset + "."
	}
	if m := p.Maintenance[f.Asset]; m != nil {
		c.Recovery += " Recovery plan " + m.Recovery + "."
		switch m.Restart {
		case "service":
			c.Impact += " Plan a service restart and a readiness check."
		case "reboot":
			c.Impact += " Reserve downtime for a reboot and check persistence."
		case "unknown":
			c.Impact += " Restart requirements remain unknown."
		}
	} else {
		c.Impact += " Allow for interruption when replacing running instances."
	}
	if len(o.Defenses) > 0 {
		c.Protect = o.Defenses[0]
	}
	if !stale && !f.Conflict && o.Applicability != "Disputed" && f.Intelligence.Confidence != "conflicting" {
		if protect, test := protection(f, rec); protect != "" {
			c.Protect = protect
			c.Test += " " + test
		}
	}
	if f.Intelligence.Wild || rec.Listed || !rec.Active.IsZero() {
		c.Impact += " Exploitation is documented elsewhere. Reduce exposure during testing and prioritize a controlled change window."
	}
	if slices.Contains(f.Intelligence.Options, "unsupported") {
		c.Change = "The report flags a possible support gap. Compare a maintained release or base image before relying on a package update."
	}
	if a := o.Explanation.Advice; a != nil {
		c.Protect = a.Protect
	}
	if r != nil && r.Test != "" {
		c.Protect = "Retest " + r.Control + " against " + r.Test + " after any change. Residual risk remains. " + c.Protect
	}
	if p.Workload != nil && p.Workload.SecretMount && p.Workload.Egress == "unselected" {
		c.Protect += " Restrict access to the mounted secret and limit outbound destinations to required services."
	}
	m := o.PackageMatch
	if m != nil {
		c.Basis = m.Source + " reports " + m.Name + " " + m.Version + " (" + m.State + ")."
		if m.Boundary != "" {
			c.Basis += " The historical fix boundary " + m.Boundary + " does not establish current support."
		}
	}
	if f.Intelligence.Incident || f.Decision != nil || o.Direction == "Monitor and reassess" || o.Direction == "Independently reviewed non-applicability" {
		c.Status = o.Direction
		c.Change = o.Explanation.Next
		if r != nil && r.Basis == "vendor_backport" && o.Applicability == "Reviewed fixed build" {
			c.Basis = "The signed review cites " + r.Reference + " for a fix carried in " + r.Source + " " + r.SourceVersion + ". An upstream upgrade is unnecessary on that evidence."
			c.Change = "Keep the reviewed build. Repeat the binary-to-source comparison if the distribution, stream or artifact changes."
		}
		return c
	}
	if slices.Contains(f.Intelligence.Options, "unsupported") || o.Hold != "" || f.Conflict || len(f.Overlap.Disagreements) > 0 || o.Applicability == "Disputed" {
		c.Status = "Change on hold"
		if r != nil && r.Status != "affected" {
			c.Change = "Keep the deployed version under review. Reconcile the signed disposition with current evidence before changing the build."
		}
		return c
	}
	if r == nil || r.Status != "affected" || r.Basis != "vendor_advisory" || r.Target == "" || r.Support == nil || !now.Before(r.Support.Until) || p.Workload == nil || !now.Before(p.Workload.Until) {
		return c
	}
	c.Target = r.Target
	c.Status = "Reviewed target · not tested"
	c.Basis += " The signed review " + r.Reference + " identifies " + r.Target + " as a security update for " + r.Package.Distribution + " " + r.Package.Stream + "."
	if r.Support.Method == "backport" {
		c.Basis += " This backport carries the correction on the existing software line, avoiding an upstream migration."
	}
	return c
}

func validatedInputs(d WorkloadReview, inputs map[string][]byte) bool {
	if len(inputs) > 16 {
		return false
	}
	used := map[string]bool{}
	check := func(in *plan.SourceInput, allowed []string) bool {
		if in == nil {
			return true
		}
		if !slices.Contains(allowed, in.Name) || !in.Matches(inputs[in.SHA256]) {
			return false
		}
		used[in.SHA256] = true
		return true
	}
	if d.FilterInput != nil && d.Seccomp != "unconfined" || !check(d.FilterInput, []string{"pod.json", "values.json"}) {
		return false
	}
	for _, r := range d.Findings {
		s := r.Support
		if s == nil {
			continue
		}
		if r.Target == "" || s.Until.IsZero() || !s.Until.After(d.Observed) || !slices.Contains([]string{"backport", "update"}, s.Method) || match.Compare(r.Package.Ecosystem, r.Target, r.Installed) <= 0 {
			return false
		}
		if s.Method == "backport" && (r.Source == "" || !slices.Contains([]string{"deb", "rpm", "apk"}, r.Package.Ecosystem)) {
			return false
		}
		if !check(s.Input, []string{"Containerfile", "Dockerfile", "pom.xml", "build.gradle", "go.mod", "requirements.in", "requirements.txt", "requirements.lock", "package.json"}) {
			return false
		}
	}
	return len(inputs) == len(used)
}

// Only issue an edit if every advisory for the same installed component has
// a compatible current review. One held finding must block related previews.
func (p *Portfolio) previews(inputs map[string][]byte) {
	type key struct{ asset, component, version string }
	type scope struct {
		target string
		pkg    PackageScope
		input  plan.SourceInput
	}
	candidates := map[key]scope{}
	blocked := map[key]bool{}
	targets := map[key]string{}
	conflict := map[key]bool{}
	for i := range p.Findings {
		f := &p.Findings[i]
		k := key{f.Asset, f.Component, f.Installed}
		o := f.Response
		if o != nil && o.Correction != nil && o.Correction.Target != "" {
			if t := targets[k]; t != "" && t != o.Correction.Target {
				conflict[k] = true
			}
			targets[k] = o.Correction.Target
		}
		if o == nil || o.Correction == nil || o.Correction.Target == "" || o.Review == nil || o.Review.Support == nil || o.Review.Support.Input == nil || o.Review.Dependency != "direct" {
			blocked[k] = true
			continue
		}
		v := scope{o.Correction.Target, o.Review.Package, *o.Review.Support.Input}
		if old, ok := candidates[k]; ok && old != v {
			blocked[k] = true
		}
		candidates[k] = v
	}
	for i := range p.Findings {
		f := &p.Findings[i]
		k := key{f.Asset, f.Component, f.Installed}
		if conflict[k] {
			o := f.Response
			o.Hold = "The reviewed versions for this component differ. Reconcile all affected advisories before selecting one build."
			o.Explanation.Next = o.Hold
			o.Correction.Status = "Change on hold"
			o.Correction.Target = ""
			continue
		}
		v, ok := candidates[k]
		if !ok || blocked[k] {
			continue
		}
		c := f.Response.Correction
		c.Edit = v.input.Preview(inputs[v.input.SHA256], c.Ecosystem, c.Package, c.Installed, c.Target)
	}
}
