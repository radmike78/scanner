package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Configuration carries observations, never authorizations or executable logic.
type Configuration struct {
	Version      string            `json:"version,omitempty"`
	Environment  string            `json:"environment,omitempty"`
	Architecture string            `json:"architecture,omitempty"`
	Criticality  string            `json:"criticality,omitempty"`
	Exposure     string            `json:"exposure,omitempty"`
	Complexity   string            `json:"remediation_complexity,omitempty"`
	Owner        string            `json:"owner,omitempty"`
	Attested     []string          `json:"attested,omitempty"`
	Values       map[string]string `json:"values,omitempty"`
}

type PracticeResult struct {
	App           string       `json:"application"`
	Asset         string       `json:"asset"`
	Technology    string       `json:"technology"`
	Owner         string       `json:"owner"`
	Version       string       `json:"version,omitempty"`
	Context       string       `json:"context"`
	Rule          PracticeRule `json:"rule"`
	EvidenceClass string       `json:"evidence_class"`
	Verification  string       `json:"verification_sha256,omitempty"`
	Origin        string       `json:"origin"`
	Observed      string       `json:"observed"`
	Status        string       `json:"status"`
	Priority      string       `json:"priority"`
	Reason        string       `json:"reason"`
	Conflict      bool         `json:"conflict,omitempty"`
	Exception     string       `json:"exception,omitempty"`
}
type PracticeAction struct {
	Priority string   `json:"priority"`
	Action   string   `json:"action"`
	Assets   []string `json:"assets"`
	Apps     []string `json:"applications"`
	Rules    []string `json:"rules"`
}
type Practices struct {
	Technology  string           `json:"technology,omitempty"`
	CatalogHash string           `json:"catalog_sha256"`
	ReviewDue   time.Time        `json:"review_due"`
	Archived    bool             `json:"archived,omitempty"`
	Uncovered   []string         `json:"uncovered,omitempty"`
	Version     string           `json:"version"`
	Profile     []string         `json:"profile,omitempty"`
	Approval    *PackApproval    `json:"approval,omitempty"`
	Results     []PracticeResult `json:"results"`
	Actions     []PracticeAction `json:"actions,omitempty"`
	Totals      map[string]int   `json:"totals"`
}
type practiceTarget struct {
	Configuration
	app, id, kind, source string
	tech                  []string
	dependencies          int
	controls              []ControlEvidence
}

var invalidPractice = errors.New("invalid assessment scope, conflicting evidence or practice limits exceeded")
var numericVersion = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})([.](0|[1-9][0-9]{0,5})){0,3}$`)
var evidenceName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,47}$`)

func major(v string) int {
	if !numericVersion.MatchString(v) {
		return -1
	}
	head, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(head)
	if err != nil {
		return -1
	}
	return n
}
func validProfile(profile []string) bool {
	seen := map[string]bool{}
	for _, v := range profile {
		if seen[v] || !slices.Contains(categories, v) {
			return false
		}
		seen[v] = true
	}
	return true
}

func target(w workload) (practiceTarget, error) {
	t := practiceTarget{app: w.App, id: w.ID, kind: w.Kind, tech: []string{w.Kind}, dependencies: len(w.Requires), source: "Snapshot settings"}
	if c := w.Configuration; c != nil {
		if len(w.Runs) == 1 && w.Runs[0].Status == "not_selected" && w.Runs[0].SourceHash != "" {
			t.source += " · supplied source SHA-256 " + w.Runs[0].SourceHash
		}
		if !slices.Contains([]string{"", "low", "medium", "high"}, c.Complexity) || len(c.Values) > 48 || !optionalLabel(c.Owner) || !optionalLabel(c.Architecture) || len(c.Version) > 30 || !optionalLabel(c.Version) ||
			!slices.Contains([]string{"", "public", "internal", "isolated"}, c.Exposure) || !slices.Contains([]string{"", "production", "test", "development"}, c.Environment) || !slices.Contains([]string{"", "critical", "high", "standard", "low"}, c.Criticality) {
			return t, invalidPractice
		}
		t.Configuration = *c
		t.Values = maps.Clone(c.Values)
		if len(c.Attested) > len(c.Values) {
			return t, invalidPractice
		}
		for i, key := range c.Attested {
			if _, ok := c.Values[key]; !ok || slices.Contains(c.Attested[:i], key) {
				return t, invalidPractice
			}
		}
		for k, v := range t.Values {
			if !evidenceName.MatchString(k) || k == "version" || (!slices.Contains([]string{"true", "false", "unknown", "error", "manual"}, v) && !numericVersion.MatchString(v)) {
				return t, invalidPractice
			}
		}
	}
	if t.Values == nil {
		t.Values = map[string]string{}
	}
	if t.Owner == "" {
		t.Owner = "Unassigned"
	}
	t.Values["version"] = t.Version
	var collision bool
	put := func(k, v string) {
		if prev, ok := t.Values[k]; ok && prev != v {
			collision = true
		}
		t.Values[k] = v
	}
	flag := func(k string, v *bool) {
		if v != nil {
			put(k, strconv.FormatBool(*v))
		}
	}
	if p := w.Posture; p != nil {
		t.source = "Snapshot posture and settings"
		if p.Collection != "" {
			t.source += " · collection SHA-256 " + p.Collection
		}
		t.controls = p.Controls
		if a := p.Worker; a != nil {
			flag("root", a.Root)
			flag("read_only_root", a.ReadOnly)
			flag("protected_hardlinks", a.Hardlinks)
			if a.ASLR != "" {
				put("randomize_va_space", a.ASLR)
			}
			flag("aslr_supported", a.ASLRSupported)
			flag("capabilities", a.EffectiveCaps)
			flag("privilege_gain", a.PrivilegeGain)
			if a.Unfiltered != nil {
				put("seccomp_filter", strconv.FormatBool(!*a.Unfiltered))
			}
		}
		if a := p.Cluster; a != nil {
			flag("host_access", a.HostAccess)
			if a.Exposure == "internet" {
				t.Exposure = "public"
			}
			if a.RBACRisks != nil {
				put("grants_reviewed", strconv.FormatBool(*a.RBACRisks == 0))
			}
			if i := a.Inventory; i != nil {
				flag("digest_pinned", i.Pinned)
				flag("cap_limit", i.CapLimit)
				flag("non_root", i.NonRoot)
				flag("token_automount", i.Token)
				flag("read_only_root", i.ReadOnly)
				flag("requests", i.Requests)
				flag("readiness", i.Ready)
				flag("privilege_gain", i.Escalation)
			}
		}
		if h := p.Host; h != nil {
			t.tech = append(t.tech, h.OS, h.Platform)
			if tech, version := identifyRelease(h); tech != "" {
				t.tech = append(t.tech, tech)
				if t.Version != "" && t.Version != version {
					return t, invalidPractice
				}
				t.Version = version
				t.Values["version"] = version
			}
			if h.Patch == "unsupported" {
				put("os_supported", "false")
			}
			if h.Patch == "pending" || h.Patch == "current" && h.Advisory != "" {
				put("patch_current", strconv.FormatBool(h.Patch == "current"))
			}
		}
		if a := p.AI; a != nil {
			flag("authentication", a.Authentication)
			flag("public", a.Public)
			if a.Public != nil && *a.Public {
				t.Exposure = "public"
			}
			if a.Inventory != nil {
				flag("tls_required", a.Inventory.TLS)
			}
			if a.Inventory != nil && len(a.Inventory.Devices) > 1 {
				// A single successful device cannot attest to a heterogeneous fleet.
				for _, device := range a.Inventory.Devices {
					if device.CUDA != a.CUDA || device.Driver != a.Driver {
						put("driver", "manual")
						put("cuda", "manual")
						break
					}
				}
			}
			if a.CUDA != "" && t.Values["cuda"] != "manual" {
				put("cuda", a.CUDA)
			}
			if a.Driver != "" && t.Values["driver"] != "manual" {
				put("driver", a.Driver)
			}
		}
	}
	// Carry only escalating context from vulnerability observations. An absent
	// finding never de-escalates an independent configuration check.
	for _, run := range w.Runs {
		for _, o := range run.Observations {
			if o.Context == nil {
				continue
			}
			if o.Context.Exposure == "public" {
				t.Exposure = "public"
			}
			if o.Context.Business == "critical" || o.Context.Business == "high" && t.Criticality != "critical" {
				t.Criticality = o.Context.Business
			}
		}
	}
	if collision {
		return t, invalidPractice
	}
	return t, nil
}

func (t practiceTarget) check(rule PracticeRule, at time.Time, profile []string) PracticeResult {
	r := PracticeResult{App: t.app, Asset: t.id, Technology: t.kind, Owner: t.Owner, Version: t.Version, Rule: rule, Origin: t.source, Observed: supplied(t.Values[rule.Evidence])}
	r.EvidenceClass = "Imported observation"
	if slices.Contains(t.Attested, rule.Evidence) {
		r.EvidenceClass = "Human attestation"
	}
	if t.Values[rule.Evidence] == "" || t.Values[rule.Evidence] == "unknown" {
		r.EvidenceClass = "No observation"
	}
	if rule.When != "" && slices.Contains(t.Attested, rule.When) {
		r.Context = "Applicability attested · "
	}
	r.Context += fmt.Sprintf("environment %s · architecture %s · criticality %s · exposure %s · prerequisites %d", supplied(t.Environment), supplied(t.Architecture), supplied(t.Criticality), supplied(t.Exposure), t.dependencies)
	r.Context += " · change complexity " + supplied(t.Complexity)
	if rule.When != "" {
		r.Context += " · " + rule.When + "=" + supplied(t.Values[rule.When])
	}
	if rule.Expect == "cuda_branch" {
		r.Context += " · CUDA " + supplied(t.Values["cuda"])
	}
	r.Status, r.Reason = t.verdict(rule, at, profile)
	if r.Status == "fail" && (rule.Requirement == "conditional" || rule.Requirement == "optional") {
		r.Status = "warning"
	}
	r.Priority = "Observe"
	if r.Status != "pass" && r.Status != "not_applicable" && r.Status != "not_assessed" {
		r.Priority = "Review"
		if r.Status == "insufficient_evidence" || r.Status == "assessment_error" || r.Status == "manual_verification_required" {
			r.Priority = "Verify"
		} else {
			operational := slices.Contains([]string{"lifecycle", "recovery", "resilience"}, rule.Category)
			if rule.Severity == "high" || t.Criticality == "critical" || t.Exposure == "public" || operational && t.Criticality == "high" {
				r.Priority = "High"
			}
			if rule.Severity == "high" && (t.Exposure == "public" || t.Criticality == "critical") && rule.Confidence != "low" {
				r.Priority = "Urgent"
			}
			if rule.Requirement == "optional" || rule.Confidence == "low" {
				r.Priority = "Review"
			}
			r.Reason += " " + rule.Consequence + " " + rule.Severity + " severity · " + rule.Confidence + " confidence · " + r.Context + "."
			if t.Complexity == "high" || t.dependencies > 0 {
				if r.Priority == "Review" && rule.Requirement != "optional" && rule.Confidence != "low" {
					r.Priority = "High"
				}
				r.Reason += " Start change planning early and verify rollback."
			}
			if t.dependencies > 0 {
				r.Reason += " Coordinate prerequisite changes before rollout."
			}
		}
	}
	return r
}

func (t practiceTarget) verdict(rule PracticeRule, at time.Time, profile []string) (string, string) {
	if len(profile) > 0 && !slices.Contains(profile, rule.Category) {
		return "not_assessed", "Outside the selected profile."
	}
	unknown := "insufficient_evidence"
	bad := "assessment_error"
	for _, pair := range [][2]string{{rule.Environment, t.Environment}, {rule.Architecture, t.Architecture}, {rule.Criticality, t.Criticality}} {
		if pair[0] == "" {
			continue
		}
		if pair[1] == "" {
			return unknown, "Applicability context is missing."
		}
		if pair[0] != pair[1] {
			return "not_applicable", "Outside the specified workload context."
		}
	}
	if rule.When != "" {
		switch t.Values[rule.When] {
		case "true":
		case "false":
			return "not_applicable", "The workload condition is false."
		case "", "unknown":
			return unknown, "Missing condition evidence for " + rule.When + "."
		case "manual":
			return "manual_verification_required", "Confirm applicability with the owner."
		default:
			return bad, "Invalid or failed condition measurement."
		}
	}
	if rule.MinMajor > 0 || rule.MaxMajor > 0 {
		if t.Version == "" {
			return unknown, "Product version is required."
		}
		m := major(t.Version)
		if m < 0 {
			return bad, "Invalid product version."
		}
		if m < rule.MinMajor || rule.MaxMajor > 0 && m > rule.MaxMajor {
			return "not_applicable", "Outside the rule version range."
		}
		if rule.ID == "KR-AD-2" && !slices.Contains([]int{2016, 2019, 2022, 2025}, m) {
			return "manual_verification_required", "Verify this Windows Server release."
		}
		if slices.Contains([]string{"KR-OCP-1", "KR-OCP-3", "KR-OCP-4", "KR-OCP-5"}, rule.ID) && !strings.HasPrefix(t.Version+".", "4.18.") {
			return "manual_verification_required", "Check the OpenShift documentation for the exact release."
		}
	}
	if rule.Expect == "manual" {
		return "manual_verification_required", "Requires independent review."
	}
	v := t.Values[rule.Evidence]
	switch v {
	case "", "unknown":
		return unknown, "Missing " + rule.Evidence + " evidence."
	case "error":
		return bad, "The collector reported an error."
	case "manual":
		return "manual_verification_required", "Obtain a reviewed observation."
	}
	switch rule.Expect {
	case "full_aslr", "rf3_nodes", "nkp_maintenance":
		if !numericVersion.MatchString(v) || strings.Contains(v, ".") {
			return bad, "Expected an integer measurement."
		}
		n := major(v)
		if rule.Expect == "full_aslr" {
			if n > 2 {
				return bad, "Unknown Linux ASLR mode."
			}
			if n != 2 {
				return "fail", "Full heap randomization requires mode 2."
			}
			return "pass", "Mode 2 includes heap randomization."
		}
		if rule.Expect == "nkp_maintenance" {
			if n > 2 {
				return "fail", "More than two newer NKP upgrade families. Check troubleshooting dates and entitlement."
			}
			return "pass", "Within three most recent upgrade families according to supplied inventory. Check patch status separately."
		}
		if n < 5 {
			return "fail", "RF3 requires five or more nodes."
		}
		return "pass", "Node floor met. Verify placement and fault domains separately."
	case "pg_support", "debian_lts", "ubuntu_standard", "windows_extended":
		return lifecycle(rule, v, at)
	case "cuda_branch":
		if t.Values["cuda"] == "manual" {
			return "manual_verification_required", "Review each accelerator individually."
		}
		if t.Values["cuda"] == "" || t.Values["cuda"] == "unknown" {
			return unknown, "Missing CUDA release."
		}
		cuda, driver := major(t.Values["cuda"]), major(v)
		if cuda < 0 || driver < 0 {
			return bad, "Invalid or unavailable CUDA or driver version."
		}
		minBranch := map[int]int{12: 525, 13: 580}[cuda]
		if minBranch == 0 {
			return "manual_verification_required", "CUDA release outside the reviewed branch table."
		}
		if driver < minBranch {
			return "fail", fmt.Sprintf("Below the standard driver branch floor %d. Verify compatibility packages separately.", minBranch)
		}
		return "pass", fmt.Sprintf("Meets branch floor %d only. Check patch, platform and feature constraints.", minBranch)
	default:
		if v != "true" && v != "false" {
			return bad, "Expected boolean evidence."
		}
		if v != rule.Expect {
			return "fail", "Expected " + rule.Expect + " and observed " + v + "."
		}
		return "pass", "Observed value matches the scoped predicate."
	}
}

func (p *Portfolio) evaluatePractices(rules []PracticeRule, profile []string) (*Practices, error) {
	if !validProfile(profile) {
		return nil, invalidPractice
	}
	var batches [][]PracticeRule
	targets := slices.Sorted(maps.Keys(p.targets))
	total := 0
	for _, id := range targets {
		t := p.targets[id]
		var batch []PracticeRule
		for _, rule := range rules {
			if slices.ContainsFunc(t.tech, func(v string) bool { return slices.Contains(rule.Technologies, v) }) {
				batch = append(batch, rule)
			}
		}
		total += len(batch) + len(t.controls)
		if total > 8000 {
			return nil, invalidPractice
		}
		batches = append(batches, batch)
	}
	results := make([][]PracticeResult, len(targets))
	// Bound parallelism and preserve asset and rule order regardless of scheduling.
	workers := 1
	if total >= 128 {
		workers = min(4, runtime.GOMAXPROCS(0), len(targets))
	}
	var wg sync.WaitGroup
	for k := 0; k < workers; k++ {
		wg.Go(func() {
			for i := k; i < len(targets); i += workers {
				t := p.targets[targets[i]]
				for _, rule := range batches[i] {
					results[i] = append(results[i], t.check(rule, p.Captured, profile))
				}
				for _, c := range t.controls {
					results[i] = append(results[i], t.control(c, p.Captured, profile))
				}
			}
		})
	}
	wg.Wait()
	out := &Practices{Version: practiceVersion, Profile: profile, Technology: p.technology, ReviewDue: reviewDue}
	builtins := rules
	if idx := slices.IndexFunc(rules, func(v PracticeRule) bool { return strings.HasPrefix(v.ID, "org.") }); idx >= 0 {
		builtins = rules[:idx]
	}
	raw, err := catalogBytes(builtins)
	if err != nil {
		return nil, err
	}
	out.CatalogHash = fmt.Sprintf("%x", sha256.Sum256(raw))
	for i, part := range results {
		if p.technology != "" && p.targets[targets[i]].kind != p.technology {
			for j := range part {
				part[j].Status, part[j].Priority, part[j].Reason = "not_assessed", "Observe", "Outside the selected technology profile."
			}
		}
		if len(part) == 0 {
			out.Uncovered = append(out.Uncovered, targets[i])
		}
		out.Results = append(out.Results, part...)
	}
	out.summarize()
	return out, nil
}

func (t practiceTarget) control(c ControlEvidence, at time.Time, profile []string) PracticeResult {
	rule := PracticeRule{ID: "control/" + c.Framework + "/" + c.ID, Revision: "reported", Category: "compliance", Title: c.ID, Description: "Imported control assessment", Technologies: []string{t.kind}, Source: Guidance{c.Framework, c.ID, "Submitted content, revision unverified"}, Evidence: "control", Expect: "manual", Requirement: "conditional", Severity: "unknown", Confidence: "low", Consequence: "Control objective may be unmet.", Action: "Review control " + c.ID + " against the approved benchmark.", Impact: "Confirm applicability with the control owner.", Verify: "Repeat the approved assessment.", Mapping: c.Framework, Exception: "A submitted waiver is not an independently approved exception."}
	r := t.check(rule, at, profile)
	r.EvidenceClass = "Imported control"
	if c.Method == "manual" {
		r.EvidenceClass = "Human attestation"
	}
	r.Observed = strings.TrimSpace(c.Method + " " + c.Result + " " + c.Until)
	if c.Digest != "" {
		r.Origin += " · control evidence " + c.Digest
	}
	if r.Status == "not_assessed" {
		return r
	}
	r.Reason = "Source-reported result only. Confirm benchmark scope and revision independently."
	switch {
	case c.Method == "automated" && (c.Result == "pass" || c.Result == "fail"):
		r.Status = c.Result
		if c.Result == "pass" {
			r.Priority = "Observe"
		} else {
			r.Priority = "Review"
		}
	case c.Method == "missing" || c.Result == "inconclusive":
		r.Status = "insufficient_evidence"
	case c.Result == "error":
		r.Status = "assessment_error"
	case c.Result == "not applicable":
		r.Status = "not_applicable"
		r.Priority = "Observe"
	case c.Result == "not evaluated":
		r.Status = "not_assessed"
		r.Priority = "Observe"
	}
	return r
}

func (p *Practices) summarize() {
	p.Totals = map[string]int{}
	p.Actions = nil
	type actionKey struct{ Evidence, Expect, Action string }
	groups := map[actionKey]int{}
	ranks := map[string]int{"Urgent": 3, "High": 2, "Review": 1}
	type key struct{ asset, field string }
	expected := map[key]string{}
	for _, r := range p.Results {
		if (r.Rule.Expect != "true" && r.Rule.Expect != "false") || r.Status == "not_applicable" || r.Status == "not_assessed" {
			continue
		}
		k := key{r.Asset, r.Rule.Evidence}
		if v, ok := expected[k]; ok && v != r.Rule.Expect {
			expected[k] = "conflict"
		} else {
			expected[k] = r.Rule.Expect
		}
	}
	for i := range p.Results {
		r := &p.Results[i]
		p.Totals[r.Status]++
		if r.Status == "not_applicable" || r.Status == "not_assessed" {
			continue
		}
		if expected[key{r.Asset, r.Rule.Evidence}] == "conflict" {
			if r.Conflict {
				continue
			}
			r.Conflict = true
			r.Priority = "Verify"
			r.Reason = "Conflicting requirements. Resolve scope with the policy owners before acting. " + r.Reason
			continue
		}
		if r.Status != "fail" && r.Status != "warning" {
			continue
		}
		k := actionKey{r.Rule.Evidence, r.Rule.Expect, r.Rule.Action}
		j, ok := groups[k]
		if !ok {
			j = len(p.Actions)
			groups[k] = j
			p.Actions = append(p.Actions, PracticeAction{Action: r.Rule.Action})
		}
		g := &p.Actions[j]
		if ranks[r.Priority] > ranks[g.Priority] {
			g.Priority = r.Priority
		}
		if !slices.Contains(g.Assets, r.Asset) {
			g.Assets = append(g.Assets, r.Asset)
		}
		if !slices.Contains(g.Apps, r.App) {
			g.Apps = append(g.Apps, r.App)
		}
		if !slices.Contains(g.Rules, r.Rule.ID) {
			g.Rules = append(g.Rules, r.Rule.ID)
		}
	}
	slices.SortStableFunc(p.Actions, func(a, b PracticeAction) int {
		return cmp.Or(cmp.Compare(ranks[b.Priority], ranks[a.Priority]), cmp.Compare(len(b.Assets), len(a.Assets)))
	})
}

// ConfigurationSnapshot projects a bounded settings export into the same
// inventory and evidence pipeline as a pod or host. It accepts no scanner runs.
func ConfigurationSnapshot(data []byte, category string) ([]byte, error) {
	return ConfigurationProfile(data, category, "")
}

// ConfigurationProfile keeps every supplied asset visible, including excluded observations.
func ConfigurationProfile(data []byte, category, technology string) ([]byte, error) {
	var doc struct {
		Schema   string    `json:"schema"`
		Captured time.Time `json:"captured_at"`
		Assets   []struct {
			ID       string         `json:"id"`
			App      string         `json:"application"`
			Kind     string         `json:"kind"`
			Settings *Configuration `json:"configuration"`
		} `json:"assets"`
	}
	if len(data) > maxSnapshotBytes || checkComplexity(data) != nil || json.Unmarshal(data, &doc, json.RejectUnknownMembers(true)) != nil ||
		doc.Schema != "krino.configuration/v1" || len(doc.Assets) > 256 {
		return nil, invalidPractice
	}
	s := snapshot{Technology: technology, Schema: "krino.snapshot/v1", Captured: doc.Captured}
	if category != "" {
		s.Profile = []string{category}
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, a := range doc.Assets {
		if a.Settings == nil {
			return nil, invalidPractice
		}
		s.Assets = append(s.Assets, workload{ID: a.ID, Kind: a.Kind, App: a.App, Configuration: a.Settings, Expected: []string{"vulnerability-assessment"},
			Runs: []run{{Engine: "vulnerability-assessment", SourceHash: pin, Status: "not_selected"}}})
	}
	return encodeEnriched(&s)
}
