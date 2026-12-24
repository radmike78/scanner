// Package report renders scored findings.
//
// SARIF is the output format for CI because GitHub, GitLab and Azure DevOps all
// ingest it. The interesting part is what goes in properties: the score, its
// factors, the runtime evidence and the suppression justification travel with
// every result, so a developer reading a CI annotation can see why this finding
// is being shown to them and 400 others are not.
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/finding"
)

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
)

// SARIF is the subset of the 2.1.0 schema this tool emits.
type SARIF struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Invocations []Invocation   `json:"invocations,omitempty"`
	Properties  map[string]any `json:"properties,omitempty"`
	Tool        Tool           `json:"tool"`
	Results     []Result       `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

type Rule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name,omitempty"`
	ShortDescription *Message         `json:"shortDescription,omitempty"`
	FullDescription  *Message         `json:"fullDescription,omitempty"`
	Properties       map[string]any   `json:"properties,omitempty"`
	DefaultConfig    *ReportingConfig `json:"defaultConfiguration,omitempty"`
}

type ReportingConfig struct {
	Level string `json:"level"`
}

type Message struct {
	Text string `json:"text"`
}

type Result struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      Message           `json:"message"`
	Locations    []Location        `json:"locations,omitempty"`
	Suppressions []Suppression     `json:"suppressions,omitempty"`
	Properties   map[string]any    `json:"properties,omitempty"`
	Fingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type Location struct {
	LogicalLocations []LogicalLocation `json:"logicalLocations,omitempty"`
}

type LogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// Suppression carries the machine-readable justification. SARIF consumers hide
// suppressed results by default, which is exactly the behaviour wanted for a
// vendor not_affected statement — and the justification stays in the file, so
// the decision is auditable rather than invisible.
type Suppression struct {
	Kind          string `json:"kind"` // external
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

// BuildSARIF renders scored findings. Suppressed findings are included with a
// suppression record rather than dropped: "we hid 400 things" must always be
// inspectable.
func BuildSARIF(findings []finding.Finding, toolVersion string) SARIF {
	rules := map[string]Rule{}
	results := make([]Result, 0, len(findings))

	for _, f := range findings {
		if _, ok := rules[f.RuleID]; !ok {
			rules[f.RuleID] = Rule{
				ID:               f.RuleID,
				Name:             f.RuleID,
				ShortDescription: &Message{Text: or(f.Title, f.RuleID)},
				FullDescription:  &Message{Text: or(f.Description, f.Title)},
				DefaultConfig:    &ReportingConfig{Level: level(f)},
				Properties: map[string]any{
					"category": string(f.Category),
					"feed":     f.Feed,
				},
			}
		}
		results = append(results, result(f))
	}

	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ruleList := make([]Rule, 0, len(ids))
	for _, id := range ids {
		ruleList = append(ruleList, rules[id])
	}

	return SARIF{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:           "scanner",
				Version:        toolVersion,
				InformationURI: "https://github.com/radmike78/scanner",
				Rules:          ruleList,
			}},
			Results: results,
		}},
	}
}

func result(f finding.Finding) Result {
	props := map[string]any{
		"assetId":      f.Asset,
		"category":     string(f.Category),
		"severity":     string(f.Severity),
		"feed":         f.Feed,
		"fixState":     string(f.FixState),
		"reachability": string(f.Reachability),
	}
	if f.FixedVersion != "" {
		props["fixedVersion"] = f.FixedVersion
	}
	if f.Package != nil {
		props["package"] = f.Package.Name
		props["packageVersion"] = f.Package.Version
		if f.Package.PURL != "" {
			props["purl"] = f.Package.PURL
		}
	}
	if f.Threat.EPSS > 0 {
		props["epss"] = f.Threat.EPSS
	}
	if f.Threat.KEV {
		props["kev"] = true
	}
	if f.Threat.EUExploited {
		props["euExploited"], props["euvdId"] = true, f.Threat.EUVDID
	}
	if f.Threat.CVSSBase > 0 {
		props["cvssBase"] = f.Threat.CVSSBase
	}
	if len(f.Evidence) > 0 {
		ev := make([]map[string]any, 0, len(f.Evidence))
		for _, e := range f.Evidence {
			m := map[string]any{"kind": string(e.Kind)}
			if e.Path != "" {
				m["path"] = e.Path
			}
			if e.Process != "" {
				m["process"] = e.Process
			}
			if e.Port != 0 {
				m["port"] = e.Port
			}
			if e.Count != 0 {
				m["count"] = e.Count
			}
			ev = append(ev, m)
		}
		props["runtimeEvidence"] = ev
	}
	res := Result{
		RuleID:  f.RuleID,
		Level:   level(f),
		Message: Message{Text: message(f)},
		Locations: []Location{{LogicalLocations: []LogicalLocation{{
			Name:               pkgName(f),
			FullyQualifiedName: f.Asset,
			Kind:               "module",
		}}}},
		Properties:   props,
		Fingerprints: map[string]string{"krinoKey/v1": f.Key()},
	}
	if f.Score != nil {
		props["score"] = f.Score.Value
		props["action"] = string(f.Score.Action)
		props["reason"] = f.Score.Reason
		if len(f.Score.Factors) > 0 {
			factors := make([]map[string]any, 0, len(f.Score.Factors))
			for _, fa := range f.Score.Factors {
				factors = append(factors, map[string]any{
					"name": fa.Name, "value": fa.Value, "weight": fa.Weight, "note": fa.Note,
				})
			}
			props["scoreFactors"] = factors
		}
		if f.Score.Action == finding.ActionSuppress {
			just := f.Score.SuppressedBy
			if f.VEX != nil && f.VEX.Justification != "" {
				just = f.Score.SuppressedBy + ": " + f.VEX.Justification
			}
			res.Suppressions = []Suppression{{
				Kind:          "external",
				Status:        "accepted",
				Justification: just,
			}}
		}
	}
	return res
}

// level maps the action, not the severity, onto SARIF levels. A critical CVE in
// a package that never loads is not an error the pipeline should fail on.
func level(f finding.Finding) string {
	if f.Score == nil {
		switch f.Severity {
		case finding.SeverityCritical, finding.SeverityHigh:
			return "error"
		case finding.SeverityMedium:
			return "warning"
		default:
			return "note"
		}
	}
	switch f.Score.Action {
	case finding.ActionAct:
		return "error"
	case finding.ActionSchedule:
		return "warning"
	default:
		return "note"
	}
}

func message(f finding.Finding) string {
	var b strings.Builder
	if f.Package != nil {
		fmt.Fprintf(&b, "%s in %s %s", f.RuleID, f.Package.Name, f.Package.Version)
	} else {
		b.WriteString(f.RuleID)
	}
	if f.FixedVersion != "" {
		fmt.Fprintf(&b, " (fixed in %s)", f.FixedVersion)
	} else if f.FixState != "" && f.FixState != finding.FixStateFixed {
		fmt.Fprintf(&b, " (%s)", f.FixState)
	}
	if f.Score != nil {
		fmt.Fprintf(&b, " — %s, score %.1f", f.Score.Action, f.Score.Value)
		if len(f.Score.Reason) > 0 {
			fmt.Fprintf(&b, ": %s", strings.Join(f.Score.Reason, "; "))
		}
	}
	return b.String()
}

func pkgName(f finding.Finding) string {
	if f.Package != nil {
		return f.Package.Name
	}
	return f.Asset
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// A portfolio has assessed components, not source-code line numbers. Preserve
// logical locations and original per-engine evidence without inventing paths.
type Invocation struct {
	Success       bool           `json:"executionSuccessful"`
	Notifications []Notification `json:"toolExecutionNotifications,omitempty"`
}

type Notification struct {
	Level   string  `json:"level"`
	Message Message `json:"message"`
}

func (p *Portfolio) portfolioSARIF() SARIF {
	invocation := Invocation{Success: p.Totals.Gaps == 0 && (p.Authentication == nil || p.Authentication.Gaps == 0)}
	if !invocation.Success {
		invocation.Notifications = []Notification{{Level: "error", Message: Message{Text: "Incomplete scanner coverage. Inspect the run coverage and policy before using these results."}}}
	}
	run := Run{Tool: Tool{Driver: Driver{Name: "Krino"}}, Results: make([]Result, 0, len(p.Findings)), Invocations: []Invocation{invocation}, Properties: map[string]any{
		"snapshotSha256": p.Digest, "capturedAt": p.Captured, "applicationFilter": p.Scope, "coverage": p.Coverage, "totals": p.Totals, "counting": p.Counting, "workloadChecks": p.Checks,
	}}
	if p.Authentication != nil {
		run.Properties["authentication"] = p.Authentication
	}
	if p.Review != nil {
		run.Properties["signedReview"] = p.Review
	}
	// Do not copy free-form evidence strings into SARIF message markup.
	for _, f := range p.Findings {
		level := "note"
		switch f.Risk.Level {
		case "Urgent":
			level = "error"
		case "High", "Review":
			level = "warning"
		}
		id, _ := json.Marshal(f.Identity)
		r := Result{RuleID: f.Advisory, Level: level, Message: Message{Text: "Review the affected component and the attached scanner evidence."},
			Locations:    []Location{{LogicalLocations: []LogicalLocation{{Name: f.Component, FullyQualifiedName: f.Asset, Kind: "module"}}}},
			Fingerprints: map[string]string{"krinoInstance/v1": fmt.Sprintf("%x", sha256.Sum256(id))},
			Properties:   map[string]any{"instance": f},
		}
		if p.Review != nil && f.Decision != nil && f.Decision.Verdict == "false_positive" {
			r.Suppressions = []Suppression{{Kind: "external", Status: "accepted", Justification: f.Decision.Reason}}
		}
		run.Results = append(run.Results, r)
	}
	if b := p.Practices; b != nil {
		run.Properties["practices"] = b
		if p.History != nil {
			run.Properties["practiceChanges"] = p.History.Practices
		}
		for _, item := range b.Results {
			if item.Status != "fail" && item.Status != "warning" {
				continue
			}
			level := "warning"
			if item.Status == "fail" {
				level = "error"
			}
			run.Results = append(run.Results, Result{RuleID: "practice/" + item.Rule.ID, Level: level, Message: Message{Text: "Review this workload practice and its attached evidence."}, Locations: []Location{{LogicalLocations: []LogicalLocation{{Name: item.Technology, FullyQualifiedName: item.Asset, Kind: "module"}}}}, Properties: map[string]any{"practice": item}})
		}
	}
	return SARIF{Schema: sarifSchema, Version: sarifVersion, Runs: []Run{run}}
}
