// Package console presents a saved portfolio. Its static export has no network access.
package console

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"strings"

	"github.com/radmike78/scanner/pkg/report"
	"github.com/radmike78/scanner/pkg/tasknav"
)

//go:embed app.js
var script string

//go:embed app.css
var style string

type Session struct {
	Originals bool
	Tenant    string
	Role      string
	Actor     string
	History   []Event
	Analysts  []string
	Expires   string
}

type Priority struct {
	Level    string
	Severity string
	Reasons  []string
}

// A review order for incomplete evidence, never an execution or release decision.
func rank(f report.Instance) Priority {
	p := Priority{Level: "Routine", Severity: "Unknown"}
	labels := []string{"Unknown", "Negligible", "Low", "Medium", "High", "Critical"}
	worst := 0
	var epss *float64
	urgent := false
	for _, e := range f.Evidence {
		for i, s := range labels {
			if strings.EqualFold(s, e.Severity) && i > worst {
				worst = i
			}
		}
		if e.EPSS != nil && (epss == nil || *epss < *e.EPSS) {
			epss = e.EPSS
		}
		if e.Priority == "act_now" || e.Priority == "act" {
			urgent = true
		}
	}
	p.Severity = labels[worst]
	if f.Decision != nil && f.Decision.Verdict == "false_positive" {
		p.Level = "Reviewed"
		p.Reasons = []string{"Signed false-positive decision at export. " + f.Decision.Reason}
		return p
	}
	if worst == 0 {
		p.Level = "Review"
		p.Reasons = append(p.Reasons, "No recognized severity was supplied.")
	} else {
		p.Reasons = append(p.Reasons, "Highest reported severity is "+strings.ToLower(p.Severity)+".")
	}
	if epss != nil {
		p.Reasons = append(p.Reasons, fmt.Sprintf("Highest reported EPSS is %.2f%%.", 100*(*epss)))
	} else {
		p.Reasons = append(p.Reasons, "EPSS is unknown.")
	}
	if f.Overlap.Complete < f.Overlap.Expected {
		p.Level = "Review"
		p.Reasons = append(p.Reasons, "Coverage is incomplete. Check missing runs.")
	}
	if len(f.Overlap.Disagreements) > 0 {
		p.Level = "Review"
		topics := strings.Join(f.Overlap.Disagreements, ", ")
		p.Reasons = append(p.Reasons, "Resolve conflicting claims about "+strings.ReplaceAll(topics, "proposal", "the proposed fix")+".")
	}
	if worst >= 4 || (epss != nil && *epss >= 0.1) {
		p.Level = "High"
	}
	if urgent || worst == 5 || (epss != nil && *epss >= 0.5) {
		p.Level = "Urgent"
	}
	if urgent {
		p.Reasons = append(p.Reasons, "A source asks for immediate action.")
	}
	return p
}

func hash(s string) string {
	v := sha256.Sum256([]byte(s))
	return base64.StdEncoding.EncodeToString(v[:])
}

func policy(live bool) string {
	connect := "'none'"
	if live {
		connect = "'self'"
	}
	return "default-src 'none'; script-src 'sha256-" + hash(script) + "'; style-src 'sha256-" + hash(style) + "'; connect-src " + connect + "; base-uri 'none'; form-action 'none'; object-src 'none'"
}

func Render(w io.Writer, p *report.Portfolio, s Session) error {
	scores := make([]Priority, len(p.Findings))
	subjects := make([]string, len(p.Findings))
	for i, f := range p.Findings {
		scores[i] = rank(f)
		subjects[i] = subject(f)
	}
	data, err := json.Marshal(struct {
		Portfolio *report.Portfolio
		Tasks     []tasknav.Task
		Priority  []Priority
		Session   Session
		Subjects  []string
	}{p, tasknav.All(), scores, s, subjects})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="%s">
<title>Krino · Assessment workspace</title><style>%s</style></head>
<body><a class="skip" href="#content">Skip to content</a>
<header></header><main id="content" tabindex="-1"></main><footer></footer>
<dialog aria-labelledby="title"></dialog><article id="paper"></article>
<noscript>This workspace requires JavaScript. Use the static HTML report for a script-free view.</noscript>
<template id="data">%s</template><script>%s</script></body></html>`, policy(s.Role != ""), style, html.EscapeString(string(data)), script)
	return err
}
