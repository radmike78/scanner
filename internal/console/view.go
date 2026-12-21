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

	"github.com/radmike78/scanner/pkg/report"
	"github.com/radmike78/scanner/pkg/tasknav"
)

//go:embed app.js
var script string

//go:embed app.css
var style string

type Session struct {
	DirectoryUntil string            `json:",omitempty"`
	BrowserUntil   string            `json:",omitempty"`
	ExceptionDays  []int             `json:",omitempty"`
	Delegation     *exceptionMandate `json:",omitempty"`
	Credential     string            `json:",omitempty"`
	Lab            json.RawMessage   `json:",omitempty"`
	Local          bool              `json:",omitempty"`
	LocalOrigin    string            `json:",omitempty"`
	BaselineOrigin string            `json:",omitempty"`
	ReportRoot     string            `json:",omitempty"`
	DecisionURL    string            `json:",omitempty"`
	Sample         json.RawMessage   `json:",omitempty"`
	Evaluation     bool              `json:",omitempty"`
	Current        bool
	Originals      bool
	Tenant         string
	Role           string
	Actor          string
	History        []Event
	Analysts       []string
	Expires        string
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
	subjects := make([]string, len(p.Findings))
	for i, f := range p.Findings {
		subjects[i] = subject(f)
	}
	data, err := json.Marshal(struct {
		Portfolio *report.Portfolio
		Tasks     []tasknav.Task
		Session   Session
		Subjects  []string
	}{p, tasknav.All(), s, subjects})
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

// Send only the limit for each visible finding. Configuration may also name
// applications and assets that are outside the caller's assessment.
func (ws *workspace) exceptionLimits() []int {
	if ws.exceptions.Maximum == nil || ws.portfolio == nil {
		return nil
	}
	limits := make([]int, len(ws.portfolio.Findings))
	for i, f := range ws.portfolio.Findings {
		limits[i] = ws.exceptions.Days(f.Identity, f.Risk.Level)
	}
	return limits
}
