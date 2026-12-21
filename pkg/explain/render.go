package explain

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"
)

//go:embed report.html.tmpl
var reportTemplate string

// MaxExpanded bounds how many vulnerabilities the HTML report spells out.
// The most urgent come first, so what is left off is the least urgent; the
// JSON output always carries every one.
const MaxExpanded = 4000

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join": strings.Join,
	"more": func(n, shown int) int { return n - shown },
	"pct":  func(v float64) float64 { return v * 100 },
	"mark": func(result string) string {
		switch result {
		case "met":
			return "✓"
		case "not_met":
			return "✗"
		}
		return "?"
	},
}).Parse(reportTemplate))

type tile struct {
	Bucket  Bucket
	Label   string
	Meaning string
	N       int
}

type fixView struct {
	Fix
	// Covers: the change installs nothing, so it covers rather than closes.
	// Review: nothing is urgent, so its date is a review date.
	Covers, Review bool
}

type targetView struct {
	Target
	Now, Soon, Routine, Watch, None int
}

type vulnView struct {
	Vuln
	Packages string
}

type htmlView struct {
	*Report
	Tiles     []tile
	TopFixes  []fixView
	MoreFixes int
	Targets   []targetView
	Vulns     []vulnView
	Truncated int
}

// WriteHTML writes the report as one self-contained page: no scripts, fonts
// or images are loaded from anywhere, so it opens the same on a disconnected
// network. Every value is escaped by html/template; published descriptions
// are shown as quotations.
func WriteHTML(w io.Writer, r *Report, topFixes int) error {
	if topFixes <= 0 {
		topFixes = 10
	}
	v := htmlView{Report: r}
	for _, b := range Buckets() {
		v.Tiles = append(v.Tiles, tile{Bucket: b, Label: b.Label(), Meaning: b.Meaning(), N: r.Counts.ByBucket[b]})
	}
	for i, f := range r.Fixes {
		if i >= topFixes {
			v.MoreFixes = len(r.Fixes) - topFixes
			break
		}
		v.TopFixes = append(v.TopFixes, fixView{Fix: f, Covers: f.NoFix, Review: f.Bucket == Watch})
	}
	for _, t := range r.Targets {
		v.Targets = append(v.Targets, targetView{Target: t, Now: t.ByBucket[FixNow], Soon: t.ByBucket[FixSoon],
			Routine: t.ByBucket[Routine], Watch: t.ByBucket[Watch], None: t.ByBucket[NoAction]})
	}
	for i, x := range r.Vulns {
		if i >= MaxExpanded {
			v.Truncated = len(r.Vulns) - MaxExpanded
			break
		}
		v.Vulns = append(v.Vulns, vulnView{Vuln: x, Packages: packagesLine(x.Affected)})
	}
	return tmpl.Execute(w, v)
}

// packagesLine is the one-line "what is affected" under a vulnerability.
func packagesLine(in []Affected) string {
	var names, targets []string
	for _, a := range in {
		if a.Package != "" {
			names = appendUnique(names, a.Package)
		}
		targets = appendUnique(targets, a.Target)
	}
	s := strings.Join(firstN(names, 4), ", ")
	if len(names) > 4 {
		s += fmt.Sprintf(" and %d more", len(names)-4)
	}
	if len(targets) > 1 {
		s += fmt.Sprintf(" · in %d images", len(targets))
	}
	return s
}

func firstN(in []string, n int) []string {
	if len(in) > n {
		return in[:n]
	}
	return in
}

// WriteText writes the short version for a terminal: the conclusion, the
// first few changes to make, and the most urgent vulnerabilities explained.
// It is a summary of the report, not a replacement for it.
func WriteText(w io.Writer, r *Report, top int) error {
	if top <= 0 {
		top = 5
	}
	e := &errWriter{w: w}
	e.printf("%s\n", r.Headline)
	for _, t := range r.Takeaways {
		e.printf("%s\n", wrap(t, "", 100))
	}
	e.printf("\n")
	for _, b := range Buckets() {
		e.printf("  %-26s %5d   %s\n", b.Label(), r.Counts.ByBucket[b], b.Meaning())
	}
	if len(r.Gaps) > 0 {
		e.printf("\nNOT EVERYTHING COULD BE CHECKED (unknown is not safe)\n")
		for _, g := range firstN(r.Gaps, 8) {
			e.printf("  - %s\n", g)
		}
		if len(r.Gaps) > 8 {
			e.printf("  - and %d more\n", len(r.Gaps)-8)
		}
	}

	if len(r.Fixes) > 0 {
		e.printf("\nWHAT TO DO FIRST\n")
		for i, f := range r.Fixes {
			if i >= top {
				e.printf("  ... and %d more change(s)\n", len(r.Fixes)-top)
				break
			}
			verb := "closes"
			if f.NoFix {
				verb = "covers"
			}
			due := ""
			if !f.Due.IsZero() {
				due = ", due " + f.Due.Format("2 Jan 2006")
				switch {
				case f.Bucket == Watch:
					due = ", review by " + f.Due.Format("2 Jan 2006")
				case f.Overdue:
					due = ", overdue (the deadline was " + f.Due.Format("2 Jan 2006") + ")"
				}
			}
			e.printf("%2d. [%s] %s\n", f.Rank, f.Label, wrap(f.Title, "    ", 96))
			e.printf("    %s %s%s · %s\n", verb, plural(f.Closes, "vulnerability", "vulnerabilities"), due, f.Target)
			if f.Why != "" {
				e.printf("    Why: %s\n", wrap(f.Why, "    ", 96))
			}
		}
	}

	shown := 0
	for _, v := range r.Vulns {
		if shown >= top || v.Bucket == NoAction {
			break
		}
		if shown == 0 {
			e.printf("\nTHE MOST URGENT, EXPLAINED\n")
		}
		shown++
		e.printf("\n%s · %s\n", v.ID, v.Title)
		e.printf("  Decision               %s\n", wrap(strings.TrimSpace(v.Label+". "+v.Why), "                         ", 100))
		e.printf("  What is it?            %s\n", wrap(v.WhatItIs, "                         ", 100))
		if len(v.HowAttack) > 0 {
			e.printf("  How an attack works    %s\n", wrap(strings.Join(v.HowAttack, " "), "                         ", 100))
		}
		e.printf("  Is anyone exploiting?  %s\n", wrap(v.InTheWild, "                         ", 100))
		e.printf("  Exploitable here?      %s\n", wrap(strings.TrimSpace(v.HereLabel+". "+v.Here), "                         ", 100))
		e.printf("  If it is exploited     %s\n", wrap(v.IfExploited, "                         ", 100))
		for _, x := range v.Worse {
			e.printf("    worse here           %s\n", wrap(x, "                         ", 100))
		}
		for _, x := range v.Limited {
			e.printf("    limited here         %s\n", wrap(x, "                         ", 100))
		}
		e.printf("  What to do             %s\n", wrap(v.WhatToDo, "                         ", 100))
		if v.Until != "" {
			e.printf("  Until then             %s\n", wrap(v.Until, "                         ", 100))
		}
	}
	if rest := len(r.Vulns) - shown; rest > 0 && shown > 0 {
		e.printf("\n%d more are explained in the full report.\n", rest)
	}
	return e.err
}

// wrap breaks s at width, indenting continuation lines.
func wrap(s, indent string, width int) string {
	width -= len(indent)
	if width < 30 {
		width = 30
	}
	var out []string
	line := ""
	for _, word := range strings.Fields(s) {
		if line != "" && len(line)+1+len(word) > width {
			out = append(out, line)
			line = word
			continue
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		out = append(out, line)
	}
	return strings.Join(out, "\n"+indent)
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}
