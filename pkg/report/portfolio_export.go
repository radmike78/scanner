package report

import (
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"strconv"
	"strings"
	"time"
)

//go:embed portfolio.html
var portfolioPage string
var portfolioTemplate = template.Must(template.New("portfolio").Parse(portfolioPage))

// Write emits only derived data. Originals remain under the caller's access controls.
func (p *Portfolio) Write(w io.Writer, format string) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(p)
	case "html":
		return portfolioTemplate.Execute(w, p)
	case "sarif":
		return json.NewEncoder(w).Encode(p.portfolioSARIF())
	case "xlsx":
		return p.writeWorkbook(w)
	case "csv":
		return p.writeCSV(w)
	default:
		return errors.New("report format must be json, html, csv, sarif or xlsx")
	}
}

// Quoting alone does not prevent spreadsheet formula evaluation. The reader
// rejects control characters and leading whitespace before we reach this path.
func spreadsheetText(s string) string {
	if s != "" && strings.ContainsRune("=+-@＝＋－＠", []rune(s)[0]) {
		return "'" + s
	}
	return s
}

func (p *Portfolio) writeCSV(w io.Writer) error {
	c := csv.NewWriter(w)
	if err := p.writeRecords(func(record []string) error {
		for i, v := range record {
			record[i] = spreadsheetText(v)
		}
		return c.Write(record)
	}); err != nil {
		return err
	}
	c.Flush()
	return c.Error()
}

// Keep the audit fields and record ordering identical across tabular formats.
func (p *Portfolio) writeRecords(write func([]string) error) error {
	// Keep rows rectangular, including coverage rows for empty or missing runs.
	header := []string{"record", "snapshot_sha256", "captured_at", "incomplete_runs", "application", "asset", "kind", "engine", "status", "version", "feed", "advisory", "component", "installed", "ordinal", "disposition", "severity", "epss", "proposal", "conflict", "distinct_advisories", "instances", "assets", "observations", "note",
		"lineage", "reporting_engines", "expected_engines", "complete_engines", "complete_reporting_engines", "all_declared_reported", "disagreements", "impact", "priority", "rationale",
		"one_engine", "two_engines", "three_or_more_engines", "instances_with_disagreements", "reviewer", "key_sha256", "review_sha256", "issued_at", "expires_at", "checked_at", "verdict", "evidence_ref", "producer_key_sha256", "policy_sha256", "policy_incomplete_runs", "valid_until", "source_sha256", "source_advisory", "review_priority", "review_reasons", "risk_context", "application_count", "urgent_instances", "review_wave", "prerequisite", "rule_id", "rule_revision", "category", "source", "source_revision", "reference", "observed", "requirement", "owner", "confidence", "remediation_impact", "verify", "mapping", "exception", "policy_version", "expected_value", "rule_title", "context", "consequence"}
	if err := write(header); err != nil {
		return err
	}
	var failure error
	row := func(kind string, id Identity, fields map[string]string) {
		if failure != nil {
			return
		}
		record := []string{kind, p.Digest, p.Captured.Format(time.RFC3339Nano), strconv.Itoa(p.Totals.Gaps), id.App, id.Asset, id.Kind}
		fields["advisory"], fields["component"], fields["installed"] = id.Advisory, id.Component, id.Installed
		for _, name := range header[len(record):] {
			record = append(record, fields[name])
		}
		failure = write(record)
	}
	n := strconv.Itoa
	row("summary", Identity{App: p.Scope}, map[string]string{"one_engine": n(p.Overlap.One), "two_engines": n(p.Overlap.Two), "three_or_more_engines": n(p.Overlap.More), "instances_with_disagreements": n(p.Overlap.Disagreements), "all_declared_reported": n(p.Overlap.AllReported), "note": p.Counting, "distinct_advisories": n(p.Totals.Advisories), "instances": n(p.Totals.Instances), "assets": n(p.Totals.Assets), "observations": n(p.Totals.Observations)})
	authentication := func(kind string, v *Authentication) {
		if v == nil {
			return
		}
		row(kind, Identity{App: p.Scope}, map[string]string{
			"producer_key_sha256": v.KeyDigest, "policy_sha256": v.PolicyDigest,
			"policy_incomplete_runs": n(v.Gaps), "checked_at": v.Checked.Format(time.RFC3339Nano),
			"valid_until": v.ValidUntil.Format(time.RFC3339Nano),
		})
	}
	authentication("snapshot_authentication", p.Authentication)
	for _, r := range p.Coverage {
		row("coverage", Identity{App: r.App, Asset: r.Asset, Kind: r.Kind}, map[string]string{"engine": r.Engine, "status": r.Status, "version": r.Version, "feed": r.Feed, "lineage": r.Lineage, "source_sha256": r.SourceHash, "observations": n(r.Observations)})
	}
	for _, c := range p.Checks {
		row("workload_check", Identity{App: c.App, Asset: c.Asset, Kind: c.Kind, Component: c.Topic}, map[string]string{"status": c.Status, "note": c.Detail, "rationale": c.Action})
	}
	if b := p.Practices; b != nil {
		if a := b.Approval; a != nil {
			row("pack_approval", Identity{}, map[string]string{"reviewer": a.Reviewer, "key_sha256": a.Signer, "policy_sha256": a.Hash, "expires_at": a.Expires.Format(time.RFC3339), "checked_at": a.Checked.Format(time.RFC3339), "note": a.License, "rule_revision": a.Revision})
		}
		for _, item := range b.Results {
			r := item.Rule
			row("practice", Identity{App: item.App, Asset: item.Asset, Kind: item.Technology}, map[string]string{"policy_version": b.Version, "rule_id": r.ID, "rule_title": r.Title, "rule_revision": r.Revision, "category": r.Category, "source": r.Source.Publisher, "source_revision": r.Source.Revision, "reference": r.Source.Reference, "observed": item.Observed, "expected_value": r.Expect, "requirement": r.Requirement, "owner": item.Owner, "confidence": r.Confidence, "remediation_impact": r.Impact, "verify": r.Verify, "mapping": r.Mapping, "exception": item.Exception, "status": item.Status, "version": item.Version, "evidence_ref": r.Evidence, "policy_sha256": b.CatalogHash, "note": item.EvidenceClass + " · " + item.Origin + " " + item.Verification, "context": item.Context, "consequence": r.Consequence, "conflict": strconv.FormatBool(item.Conflict), "severity": r.Severity, "proposal": r.Action, "priority": item.Priority, "rationale": item.Reason})
		}
		for _, g := range b.Actions {
			row("practice_action", Identity{}, map[string]string{"priority": g.Priority, "proposal": g.Action, "assets": n(len(g.Assets)), "application_count": n(len(g.Apps)), "rule_id": strings.Join(g.Rules, ", ")})
		}
	}
	if p.History != nil {
		for _, d := range p.History.Practices {
			row("practice_change", Identity{App: d.App, Asset: d.Asset}, map[string]string{"rule_id": d.ID, "status": d.Change, "note": d.Before, "observed": d.After})
		}
	}
	for _, a := range p.Actions {
		row("proposal", Identity{App: a.App}, map[string]string{"proposal": a.Change, "distinct_advisories": n(len(a.Advisories)), "instances": n(a.Instances), "assets": n(a.Assets)})
	}
	for _, a := range p.Shared {
		row("shared_change", Identity{Component: a.Component, Installed: a.Installed}, map[string]string{"proposal": a.Change, "application_count": n(len(a.Applications)), "urgent_instances": n(a.Urgent), "instances": n(a.Instances), "assets": n(a.Assets), "distinct_advisories": n(len(a.Advisories))})
		for _, app := range a.Applications {
			row("shared_application", Identity{App: app, Component: a.Component, Installed: a.Installed}, map[string]string{"proposal": a.Change})
		}
	}
	if p.ScopedOrder {
		row("review_order_withheld", Identity{App: p.Scope}, map[string]string{"note": "Use the full portfolio for prerequisites."})
	}
	for _, step := range p.Order {
		deps := step.Requires
		if len(deps) == 0 {
			deps = []string{""}
		}
		for _, dep := range deps {
			row("review_step", Identity{App: step.App, Asset: step.Asset}, map[string]string{"review_wave": n(step.Wave), "prerequisite": dep})
		}
	}
	for _, f := range p.Findings {
		o := f.Overlap
		if d := f.Decision; d != nil {
			v := p.Review
			row("signed_decision", f.Identity, map[string]string{
				"verdict": d.Verdict, "evidence_ref": d.Reference, "note": d.Reason, "reviewer": v.Reviewer, "key_sha256": v.KeyDigest, "review_sha256": v.DocumentDigest,
				"issued_at": v.Issued.Format(time.RFC3339Nano), "expires_at": v.Expires.Format(time.RFC3339Nano), "checked_at": v.Checked.Format(time.RFC3339Nano)})
		}
		for _, e := range f.Evidence {
			epss := ""
			if e.EPSS != nil {
				epss = strconv.FormatFloat(*e.EPSS, 'f', -1, 64)
			}
			context := ""
			if e.Context != nil {
				context = e.Context.String()
			}
			row("observation", f.Identity, map[string]string{
				"review_priority": f.Risk.Level, "review_reasons": strings.Join(f.Risk.Reasons, " "), "risk_context": context,
				"reporting_engines": n(len(f.Engines)), "expected_engines": n(o.Expected), "complete_engines": n(o.Complete), "complete_reporting_engines": n(o.CompleteReporting),
				"all_declared_reported": strconv.FormatBool(o.AllReported), "disagreements": strings.Join(o.Disagreements, ","),
				"status": e.Status, "impact": e.Impact, "priority": e.Priority, "rationale": e.Rationale,
				"source_advisory": e.SourceAdvisory, "engine": e.Engine, "ordinal": n(e.Ordinal), "disposition": e.Disposition, "severity": e.Severity, "epss": epss, "proposal": e.Proposal, "conflict": strconv.FormatBool(f.Conflict)})
		}
	}
	if h := p.History; h != nil {
		authentication("previous_authentication", h.PreviousAuthentication)
		row("comparison", Identity{App: p.Scope}, map[string]string{"note": "Previous SHA256 " + h.Digest + " at " + h.Captured.Format(time.RFC3339Nano) + ", previous gaps " + n(h.Previous.Gaps) + ", still observed " + n(h.Retained)})
		for _, id := range h.Added {
			row("newly_observed", id, map[string]string{})
		}
		for _, id := range h.Absent {
			row("no_longer_observed", id, map[string]string{})
		}
	}
	return failure
}
