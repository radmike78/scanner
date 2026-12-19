package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"time"
)

// Maintenance describes planning constraints only. No command, approval,
// controller credential or execution destination is accepted.
type Maintenance struct {
	Owner     string    `json:"owner"`
	Start     time.Time `json:"window_start"`
	End       time.Time `json:"window_end"`
	Restart   string    `json:"restart"`
	Recovery  string    `json:"rollback_ref"`
	Redundant bool      `json:"redundant"`
}

func (m *Maintenance) valid() bool {
	return m == nil || label(m.Owner) && label(m.Recovery) && !m.Start.IsZero() && m.Start.Before(m.End) && slices.Contains([]string{"unknown", "none", "service", "reboot"}, m.Restart)
}

// PackageScope describes a specific supported software line, not a claim
// of vendor support. All contributing observations must agree exactly.
type PackageScope struct {
	Ecosystem    string `json:"ecosystem"`
	Distribution string `json:"distribution"`
	Platform     string `json:"platform"`
	Stream       string `json:"stream"`
}

var scopePart = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,62}$`)
var scopePlatform = regexp.MustCompile(`^[a-z0-9]{1,20}/[a-z0-9_]{1,20}(/[a-z0-9]{1,16})?$`)

func (s *PackageScope) valid() bool {
	if s == nil {
		return true
	}
	for _, v := range []string{s.Ecosystem, s.Distribution, s.Stream} {
		if !scopePart.MatchString(v) || slices.Contains([]string{"any", "all", "unknown", "none", "unspecified", "other", "latest"}, v) {
			return false
		}
	}
	return scopePlatform.MatchString(s.Platform)
}

type Campaign struct {
	ReviewedTarget string        `json:"reviewed_target,omitempty"`
	Owners         []string      `json:"owners,omitempty"`
	Requires       []string      `json:"requires,omitempty"`
	Validation     string        `json:"validation,omitempty"`
	Approval       string        `json:"approval,omitempty"`
	ID             string        `json:"id"`
	Package        *PackageScope `json:"package_scope,omitempty"`
	Wave           int           `json:"wave"`
	Action         string        `json:"action"`
	Component      string        `json:"component"`
	Installed      string        `json:"installed"`
	Security       string        `json:"security_priority"`
	ChangeRisk     string        `json:"change_risk"`
	Reasons        []string      `json:"change_reasons"`
	Findings       []int         `json:"finding_indices"`
	Assets         []string      `json:"workloads"`
	Advisories     []string      `json:"advisories"`
	Blocks         []string      `json:"holds,omitempty"`
	Start          *time.Time    `json:"window_start,omitempty"`
	End            *time.Time    `json:"window_end,omitempty"`
}

func campaignPriority(priority string) int {
	return slices.Index([]string{"Urgent", "High", "Review", "Routine", "Reviewed"}, priority)
}

// Separate waves even for identical changes. A cross-application estimate
// must never cancel a prerequisite or conceal a conflicting target version.
func (p *Portfolio) buildCampaigns() {
	p.Campaigns = nil
	waves := map[string]int{}
	requires := map[string][]string{}
	for _, w := range p.Order {
		waves[w.Asset] = w.Wave
		requires[w.Asset] = w.Requires
	}
	type key struct {
		wave                         int
		scope                        PackageScope
		isolated, target             string
		component, installed, action string
	}
	type subject struct{ asset, component, installed string }
	actions := map[subject]string{}
	conflicts := map[subject]bool{}
	groups := map[key][]int{}
	for i, f := range p.Findings {
		if f.Decision != nil && !f.Intelligence.Incident {
			continue
		}
		id := subject{f.Asset, f.Component, f.Installed}
		action, target := f.Proposal, ""
		if f.Response != nil && f.Response.Correction != nil && f.Response.Correction.Target != "" {
			target = f.Response.Correction.Target
			action = "Test reviewed " + f.Component + " " + f.Response.Correction.Target
		}
		if old, ok := actions[id]; ok && old != action || f.Conflict {
			conflicts[id] = true
		}
		actions[id] = action
		k := key{wave: max(1, waves[f.Asset]), component: f.Component, installed: f.Installed, action: action, target: target}
		if f.Package == nil {
			k.isolated = f.Asset
		} else {
			k.scope = *f.Package
		}
		groups[k] = append(groups[k], i)
	}
	for k, indices := range groups {
		c := Campaign{ReviewedTarget: k.target, Package: p.Findings[indices[0]].Package, Wave: k.wave, Action: k.action, Component: k.component, Installed: k.installed, Security: "Routine", ChangeRisk: "Standard review", Findings: indices}
		c.Validation = "Untested. Require independent reassessment, application checks and recovery."
		c.Approval = "Application owner and independent security review before a change. No publication or deployment."
		owners, dependencies := map[string]bool{}, map[string]bool{}
		assets, advisories, blocks, reasons := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
		if c.Package == nil {
			blocks["Confirm package ecosystem, distribution, platform and supported stream."] = true
		}
		if p.ScopedOrder {
			blocks["Review dependencies in the full portfolio."] = true
		}
		if c.Action == "" {
			c.Action = "Review applicability and interim mitigation"
			blocks["No unambiguous correction."] = true
		}
		for _, i := range indices {
			f := p.Findings[i]
			if campaignPriority(f.Risk.Level) < campaignPriority(c.Security) {
				c.Security = f.Risk.Level
			}
			assets[f.Asset], advisories[f.Advisory] = true, true
			if f.Response != nil && f.Response.Hold != "" {
				blocks[f.Response.Hold] = true
			}
			if f.Overlap.Complete < f.Overlap.Expected {
				blocks["Complete missing engine coverage."] = true
			}
			if f.Intelligence.Incident {
				blocks["Coordinate incident response before remediation."] = true
			}
			if len(f.Overlap.Disagreements) > 0 || f.Intelligence.Confidence == "conflicting" || conflicts[subject{f.Asset, f.Component, f.Installed}] {
				blocks["Resolve conflicting evidence or changes."] = true
			}
			if !p.ScopedOrder {
				for _, dep := range requires[f.Asset] {
					dependencies[dep] = true
				}
			}
			m := p.Maintenance[f.Asset]
			if m == nil {
				blocks["Identify owner, maintenance window and recovery plan."] = true
				continue
			}
			owners[m.Owner] = true
			if m.Restart == "unknown" {
				blocks["Confirm restart requirements."] = true
			}
			if !m.Redundant {
				reasons["Redundancy unconfirmed."] = true
			}
			if m.Restart == "reboot" {
				reasons["Host reboot required."] = true
			}
			if m.Restart == "service" {
				reasons["Service interruption possible."] = true
			}
			if c.Start == nil || m.Start.After(*c.Start) {
				c.Start = &m.Start
			}
			if c.End == nil || m.End.Before(*c.End) {
				c.End = &m.End
			}
		}
		if c.Start != nil && !c.Start.Before(*c.End) {
			blocks["No common maintenance window. Split the change."] = true
		}
		if c.End != nil && !c.End.After(p.Captured) {
			blocks["Window expired before assessment."] = true
		}
		if len(assets) > 1 {
			reasons["Stage and verify one workload at a time."] = true
		}
		if len(reasons) > 0 {
			c.ChangeRisk = "Elevated"
		} else if len(blocks) > 0 {
			c.ChangeRisk = "Unknown"
		}
		if len(reasons) == 0 {
			reasons["Confirm compatibility and rehearse rollback before approval."] = true
		}
		c.Owners = slices.Sorted(maps.Keys(owners))
		c.Requires = slices.Sorted(maps.Keys(dependencies))
		c.Assets, c.Advisories = slices.Sorted(maps.Keys(assets)), slices.Sorted(maps.Keys(advisories))
		// Correlate the same plan across exports. Ownership, deadline and
		// evidence changes never act as new execution approval. Ledger decisions
		// remain scoped to the original assessment.
		c.ID = campaignID(c, p.Findings)
		c.Blocks, c.Reasons = slices.Sorted(maps.Keys(blocks)), slices.Sorted(maps.Keys(reasons))
		p.Campaigns = append(p.Campaigns, c)
	}
	slices.SortFunc(p.Campaigns, func(a, b Campaign) int {
		return cmp.Or(cmp.Compare(a.Wave, b.Wave), cmp.Compare(campaignPriority(a.Security), campaignPriority(b.Security)), cmp.Compare(len(b.Findings), len(a.Findings)), cmp.Compare(a.Findings[0], b.Findings[0]))
	})
}

// Campaign IDs are local correlation keys, never credentials. Include
// applications and workload identities even when the software is identical.
func campaignID(c Campaign, findings []Instance) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode([]any{"krino.campaign/v1", c.Package, c.Action, c.Component, c.Installed, c.Wave}); err != nil {
		return ""
	}
	if c.ReviewedTarget != "" {
		if err := enc.Encode(c.ReviewedTarget); err != nil {
			return ""
		}
	}
	var previous [3]string
	for _, index := range c.Findings {
		f := findings[index]
		key := [3]string{f.App, f.Asset, f.Kind}
		if key != previous {
			if err := enc.Encode(key); err != nil {
				return ""
			}
			previous = key
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
