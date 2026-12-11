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
	case "csv":
		return p.writeCSV(w)
	default:
		return errors.New("report format must be json, html or csv")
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
	// Keep rows rectangular, including coverage rows for empty or missing runs.
	header := []string{"record", "snapshot_sha256", "captured_at", "incomplete_runs", "application", "asset", "kind", "engine", "status", "version", "feed", "advisory", "component", "installed", "ordinal", "disposition", "severity", "epss", "proposal", "conflict", "distinct_advisories", "instances", "assets", "observations", "note"}
	if err := c.Write(header); err != nil {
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
		for i, v := range record {
			record[i] = spreadsheetText(v)
		}
		failure = c.Write(record)
	}
	n := strconv.Itoa
	row("summary", Identity{App: p.Scope}, map[string]string{"note": p.Counting, "distinct_advisories": n(p.Totals.Advisories), "instances": n(p.Totals.Instances), "assets": n(p.Totals.Assets), "observations": n(p.Totals.Observations)})
	for _, r := range p.Coverage {
		row("coverage", Identity{App: r.App, Asset: r.Asset, Kind: r.Kind}, map[string]string{"engine": r.Engine, "status": r.Status, "version": r.Version, "feed": r.Feed, "observations": n(r.Observations)})
	}
	for _, a := range p.Actions {
		row("proposal", Identity{App: a.App}, map[string]string{"proposal": a.Change, "distinct_advisories": n(len(a.Advisories)), "instances": n(a.Instances), "assets": n(a.Assets)})
	}
	for _, f := range p.Findings {
		for _, e := range f.Evidence {
			epss := ""
			if e.EPSS != nil {
				epss = strconv.FormatFloat(*e.EPSS, 'f', -1, 64)
			}
			row("observation", f.Identity, map[string]string{"engine": e.Engine, "ordinal": n(e.Ordinal), "disposition": e.Disposition, "severity": e.Severity, "epss": epss, "proposal": e.Proposal, "conflict": strconv.FormatBool(f.Conflict)})
		}
	}
	if h := p.History; h != nil {
		row("comparison", Identity{App: p.Scope}, map[string]string{"note": "Previous SHA256 " + h.Digest + " at " + h.Captured.Format(time.RFC3339Nano) + ", previous gaps " + n(h.Previous.Gaps) + ", still observed " + n(h.Retained)})
		for _, id := range h.Added {
			row("newly_observed", id, map[string]string{})
		}
		for _, id := range h.Absent {
			row("no_longer_observed", id, map[string]string{})
		}
	}
	if failure != nil {
		return failure
	}
	c.Flush()
	return c.Error()
}
