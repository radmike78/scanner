package explain

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/radmike78/scanner/pkg/model"
)

//go:embed report.html.tmpl
var reportTemplate string

// MaxExpanded bounds how many vulnerabilities the HTML report spells out.
// The most urgent come first, so what is left off is the least urgent; the
// JSON output always carries every one.
const MaxExpanded = 4000

// MaxNoAction bounds how many vulnerabilities that need no action the HTML
// report spells out.
const MaxNoAction = 300

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":  strings.Join,
	"more":  func(n, shown int) int { return n - shown },
	"pct":   func(v float64) float64 { return v * 100 },
	"title": upperFirst,
	// mark answers "is this condition for an attack met here".
	"mark": func(result string) string {
		switch result {
		case "met":
			return "Open to attack"
		case "not_met":
			return "Blocked"
		}
		return "Not known"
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
	// Chips are the first vulnerabilities it deals with; More counts the rest.
	Chips []string
	More  int
	// Runnable is set when the console serving the page can carry it out.
	Runnable bool
}

type targetView struct {
	Target
	Idx                             int
	Now, Soon, Routine, Watch, None int
}

type vulnView struct {
	Vuln
	// N is the position in the report's own order, most urgent first.
	N int
	// First marks the first vulnerability of a decision group in the list.
	First      bool
	GroupLabel string
	GroupCount int
	Packages   string
	// Images are the indexes of the targets it affects, space separated.
	Images string
	// Fixes are the ranks of every change that deals with it.
	Fixes  string
	Pkg    string
	Search string
	// WildShort, HereShort and FixShort are the at-a-glance answers.
	WildShort, HereShort, FixShort string
	IsNone                         bool
	// QuoteShort is the start of the official description; QuoteRest is
	// what follows, kept folded so a long record does not bury the rest.
	QuoteShort, QuoteRest string
	// HasQuoted is set when any particular is quoted from the record.
	HasQuoted bool
}

type htmlView struct {
	// Finding is the headline without the name of what was scanned,
	// which the page shows on a line of its own.
	Finding string
	// Many is set when more than one image was scanned, which is when
	// saying which image a line is about is worth the space.
	Many bool
	// TopPoints are the takeaways shown at once; MorePoints are folded.
	TopPoints, MorePoints []string
	GapsTop, GapsMore     []string
	// LeftCount is how many credentials and signs of harm there are.
	LeftCount int
	// Kinds are the kinds of flaw, in the order the list shows them.
	Kinds   []kindInfo
	Console *Console
	*Report
	Tiles      []tile
	StartFixes []fixView
	StartVulns []vulnView
	PlanFixes  []fixView
	MoreFixes  int
	Targets    []targetView
	Vulns      []vulnView
	Truncated  int
	// Chat is set when the page is served with a model to ask. A page
	// written to a file never has it.
	Chat *Chat
}

// Chat is what a served page needs to offer questions to a model.
type Chat struct {
	// Token proves a question came from the page Krino served.
	Token string
	model.Description
	NamesSent bool
}

// Console is set when the page is served by Krino's console, which can
// carry out a fix when the reader asks it to.
type Console struct {
	// Runnable are the places in the plan of the fixes it can carry out.
	Runnable map[int]bool
	// CannotRun says why no fix can be run here, when none can.
	CannotRun string
	// User is who a fix would run as.
	User string
	// Shared is set when people sign in to the console, so a fix runs on
	// the server and not as the reader.
	Shared bool
	// NoFix says why this reader is not offered the button that runs a
	// fix, when their role does not allow it.
	NoFix string
}

// maxChips is how many vulnerabilities a fix names before "and N more".
const maxChips = 12

// WriteHTML writes the report as one self-contained page: no scripts, fonts
// or images are loaded from anywhere, so it opens the same on a disconnected
// network. Every value is escaped by html/template; published descriptions
// are shown as quotations.
//
// The page shows one vulnerability at a time, chosen from a list that can be
// searched, filtered and sorted. A long page of explanations one after
// another is easy to lose your place in; a list beside a single explanation
// is not. Without scripting the same content is shown in full, in order.
func WriteHTML(w io.Writer, r *Report, planFixes int) error {
	return WriteChatHTML(w, r, planFixes, nil)
}

// WriteChatHTML writes the same page with a box under each vulnerability
// for asking a model about it. It is only useful served by Krino, which
// answers the page's questions; chat is nil for an ordinary page.
func WriteChatHTML(w io.Writer, r *Report, planFixes int, chat *Chat) error {
	return WritePage(w, r, planFixes, chat, nil)
}

// WritePage writes the page with whichever of the two extras it is given:
// a box for asking a model, and buttons for carrying out a fix. Both need
// Krino serving the page, and both are nil for a page saved to a file.
func WritePage(w io.Writer, r *Report, planFixes int, chat *Chat, console *Console) error {
	if planFixes <= 0 {
		planFixes = 40
	}
	v := htmlView{Report: r, Chat: chat, Console: console, Kinds: flawKinds, Many: len(r.Targets) > 1}
	v.Finding = upperFirst(strings.TrimPrefix(r.Headline, r.Scope+": "))
	v.TopPoints, v.MorePoints = splitAt(r.Takeaways, 3)
	v.GapsTop, v.GapsMore = splitAt(r.Gaps, 3)
	for _, l := range r.Left {
		v.LeftCount += len(l.Credentials) + len(l.Harm)
	}
	for _, b := range Buckets() {
		v.Tiles = append(v.Tiles, tile{Bucket: b, Label: b.Label(), Meaning: b.Meaning(), N: r.Counts.ByBucket[b]})
	}
	shownVuln := map[string]bool{}
	targetIdx := map[string]int{}
	for i, t := range r.Targets {
		targetIdx[t.Name] = i
		v.Targets = append(v.Targets, targetView{Target: t, Idx: i, Now: t.ByBucket[FixNow], Soon: t.ByBucket[FixSoon],
			Routine: t.ByBucket[Routine], Watch: t.ByBucket[Watch], None: t.ByBucket[NoAction]})
	}
	fixesOf := map[string][]string{}
	for _, f := range r.Fixes {
		for _, id := range f.Vulns {
			fixesOf[id] = append(fixesOf[id], fmt.Sprint(f.Rank))
		}
	}
	var last Bucket
	noAction := 0
	for i, x := range r.Vulns {
		// Vulnerabilities that need no action come last and can run to
		// thousands for one package. A page of them helps nobody: the first
		// few hundred are spelled out and the rest are counted.
		if x.Bucket == NoAction {
			noAction++
		}
		if i >= MaxExpanded || noAction > MaxNoAction {
			v.Truncated = len(r.Vulns) - i
			break
		}
		shownVuln[x.ID] = true
		vv := vulnView{Vuln: x, N: i + 1, Packages: packagesLine(x.Affected), IsNone: x.Bucket == NoAction}
		if x.Bucket != last {
			vv.First, vv.GroupLabel, vv.GroupCount = true, x.Bucket.Label(), r.Counts.ByBucket[x.Bucket]
			last = x.Bucket
		}
		var imgs []string
		seen := map[int]bool{}
		hasFix := false
		for _, a := range x.Affected {
			if idx, ok := targetIdx[a.Target]; ok && !seen[idx] {
				seen[idx] = true
				imgs = append(imgs, fmt.Sprint(idx))
			}
			if vv.Pkg == "" {
				vv.Pkg = strings.ToLower(a.Package)
			}
			hasFix = hasFix || a.Fixed != ""
		}
		vv.Images, vv.Fixes = strings.Join(imgs, " "), strings.Join(fixesOf[x.ID], " ")
		vv.Search = strings.ToLower(x.ID + " " + x.Title + " " + vv.Packages + " " + x.Component + " " + x.KindLabel)
		switch x.Exploited {
		case "active":
			vv.WildShort = "Yes, in real attacks"
		case "poc":
			vv.WildShort = "Not yet, but attack code is public"
		default:
			vv.WildShort = "No known attacks"
		}
		vv.HereShort = map[string]string{"yes": "Yes", "likely": "Likely", "possible": "Possibly", "unlikely": "Unlikely", "no": "No"}[x.HereVerdict]
		if vv.HereShort == "" {
			vv.HereShort = "Not known"
		}
		vv.QuoteShort, vv.QuoteRest = splitQuote(x.Published, 380)
		for _, sp := range x.Specifics {
			vv.HasQuoted = vv.HasQuoted || sp.Quoted
		}
		vv.FixShort = "Yes"
		if !hasFix {
			vv.FixShort = "Not yet"
		}
		v.Vulns = append(v.Vulns, vv)
		if len(v.StartVulns) < 5 && x.Bucket != NoAction && x.Bucket != Watch {
			v.StartVulns = append(v.StartVulns, vv)
		}
	}
	for i, f := range r.Fixes {
		if i >= planFixes {
			v.MoreFixes = len(r.Fixes) - planFixes
			break
		}
		fv := fixView{Fix: f, Covers: f.NoFix, Review: f.Bucket == Watch}
		// Lead first, then the rest in the fix's own order.
		ids := append([]string{}, f.Vulns...)
		for j, id := range ids {
			if id == f.Lead {
				ids[0], ids[j] = ids[j], ids[0]
				break
			}
		}
		for _, id := range ids {
			if !shownVuln[id] {
				continue
			}
			if len(fv.Chips) < maxChips {
				fv.Chips = append(fv.Chips, id)
			} else {
				fv.More++
			}
		}
		fv.Runnable = console != nil && console.Runnable[f.Rank]
		v.PlanFixes = append(v.PlanFixes, fv)
		if len(v.StartFixes) < 3 {
			v.StartFixes = append(v.StartFixes, fv)
		}
	}
	return tmpl.Execute(w, v)
}

// splitQuote cuts a long description at the end of a sentence near limit.
func splitQuote(s string, limit int) (string, string) {
	r := []rune(s)
	if len(r) <= limit+120 {
		return s, ""
	}
	cut := -1
	for i := limit; i > limit/2; i-- {
		if (r[i] == '.' || r[i] == ';') && i+1 < len(r) && r[i+1] == ' ' {
			cut = i + 1
			break
		}
	}
	if cut < 0 {
		for i := limit; i > limit/2; i-- {
			if r[i] == ' ' {
				cut = i
				break
			}
		}
	}
	if cut < 0 {
		cut = limit
	}
	return strings.TrimSpace(string(r[:cut])), strings.TrimSpace(string(r[cut:]))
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

// splitAt divides a list into what is shown at once and what is folded.
// One left-over line is not worth a fold, so it stays with the rest.
func splitAt(in []string, n int) (top, more []string) {
	if len(in) <= n+1 {
		return in, nil
	}
	return in[:n], in[n:]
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
			for _, o := range f.Options {
				if !o.Recommended {
					continue
				}
				how := o.Title + " (" + strings.ToLower(o.DisruptionLabel) + ")."
				if o.Playbook {
					how += " Krino can write an Ansible playbook for this: --ansible DIR."
				}
				if n := len(f.Options) - 1; n > 0 {
					how += fmt.Sprintf(" %s in the report.", plural(n, "other option", "other options"))
				}
				e.printf("    Smallest change that fixes it: %s\n", wrap(how, "    ", 96))
			}
		}
	}

	if len(r.Left) > 0 {
		e.printf("\nCREDENTIALS AND SIGNS OF HARM\n")
		for _, l := range r.Left {
			e.printf("  %s\n", l.Target)
			for _, c := range l.Harm {
				e.printf("    [Look now] %s\n      %s\n      %s\n", upperFirst(c.What), c.Place(), wrap(c.Do, "      ", 96))
			}
			for _, c := range l.Credentials {
				label := "Replace it"
				if !c.Sure {
					label = "Check it"
				}
				where := c.Place()
				if c.Removed {
					where += "; removed in a later layer, and still in the image"
				}
				e.printf("    [%s] %s\n      %s\n      %s\n", label, upperFirst(c.What), where, wrap(c.Do, "      ", 96))
			}
		}
		e.printf("  A value is never shown, here or in any file Krino writes. Krino looks for a short list of known signs; it is not an antivirus.\n")
	}

	if len(r.Accepted)+len(r.Lapsed) > 0 {
		e.printf("\nACCEPTED RISKS\n")
		for _, a := range r.Lapsed {
			e.printf("  [Ended %s] %s %s in %s\n      Counted again. It was accepted by %s for %s: %s\n", a.Until.Format("2 Jan 2006"), a.Vulnerability, a.Package, a.Image, a.By, a.Owner, a.Reason)
		}
		for _, a := range r.Accepted {
			mark := ""
			if a.Exploited {
				mark = " (used in real attacks)"
			}
			e.printf("  [Until %s] %s %s in %s%s\n      Not counted above. %s answers for it; recorded by %s: %s\n", a.Until.Format("2 Jan 2006"), a.Vulnerability, a.Package, a.Image, mark, a.Owner, a.By, a.Reason)
		}
	}

	if len(r.AI) > 0 {
		e.printf("\nAI WORKLOADS\n")
		for _, w := range r.AI {
			e.printf("  %s\n    %s\n", w.Target, wrap(w.What, "    ", 96))
			if w.Tally != "" {
				e.printf("    Security review: %s\n", w.Tally)
			}
			for _, c := range w.Review {
				e.printf("    [%s] %s\n      %s\n", c.Label, c.Title, wrap(strings.TrimSpace(c.Finding+" "+c.Do), "      ", 96))
			}
			if n := len(w.Ask); n > 0 {
				e.printf("    A scan cannot see everything: the report lists %d questions for whoever runs it.\n", n)
			}
		}
		e.printf("  Krino checks AI software, model files and how an AI workload is set up. It does not test how a model behaves.\n")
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
		e.printf("\n%s\n  %s · %s\n", v.Title, v.KindLabel, v.ID)
		e.printf("  In plain terms         %s\n", wrap(v.Plain, "                         ", 100))
		e.printf("  Decision               %s\n", wrap(strings.TrimSpace(v.Label+". "+v.Why), "                         ", 100))
		if v.Official != "" {
			e.printf("  Note                   %s\n", wrap(v.Official, "                         ", 100))
		}
		e.printf("  The software           %s\n", wrap(strings.TrimSpace(v.Component+" "+v.About), "                         ", 100))
		weak := v.Weakness
		if v.Mistake != "" {
			weak = "The mistake: " + v.Mistake + ". " + weak
		}
		e.printf("  The weakness           %s\n", wrap(weak, "                         ", 100))
		for i, sp := range v.Specifics {
			head := "                      "
			if i == 0 {
				head = "  About this one      "
			}
			text := sp.Text
			if sp.Quoted {
				text = "“" + text + "”"
			}
			e.printf("%s - %s\n", head, wrap(sp.Label+": "+text, "                           ", 100))
		}
		for i, st := range v.Attack {
			head := "                      "
			if i == 0 {
				head = "  How an attacker uses"
			}
			e.printf("%s %d. %s\n", head, i+1, wrap(st.Title+": "+st.Text, "                            ", 100))
		}
		e.printf("  Is anyone exploiting?  %s\n", wrap(v.InTheWild, "                         ", 100))
		e.printf("  Exploitable here?      %s\n", wrap(strings.TrimSpace(v.HereLabel+". "+v.Here), "                         ", 100))
		if v.IfExploited != "" {
			e.printf("  If it is exploited     %s\n", wrap(v.IfExploited, "                         ", 100))
		}
		for _, x := range v.Worse {
			e.printf("    worse here           %s\n", wrap(x, "                         ", 100))
		}
		for _, x := range v.Limited {
			e.printf("    limited here         %s\n", wrap(x, "                         ", 100))
		}
		for i, x := range v.Cost {
			head := "                        "
			if i == 0 {
				head = "  What it could cost    "
			}
			e.printf("%s - %s\n", head, wrap(x, "                           ", 100))
		}
		e.printf("  What to do             %s\n", wrap(v.WhatToDo, "                         ", 100))
		if v.Until != "" {
			e.printf("  Until then             %s\n", wrap(v.Until, "                         ", 100))
		}
		if v.AI != nil {
			e.printf("  Your AI model says     %s\n", wrap(v.AI.Summary, "                         ", 100))
			for i, c := range v.AI.Check {
				head := "                        "
				if i == 0 {
					head = "  It suggests checking  "
				}
				e.printf("%s - %s\n", head, wrap(c, "                           ", 100))
			}
		}
	}
	if rest := len(r.Vulns) - shown; rest > 0 && shown > 0 {
		e.printf("\n%d more are explained in the full report.\n", rest)
	}
	if m := r.Model; m != nil {
		e.printf("\nAI model: %s (%s, at %s) added an explanation to %d of the %d most urgent.\n", m.Model, m.Provider, m.Host, m.Answered, m.Asked)
		e.printf("Every decision, count and deadline is Krino's own. The model's full explanations are in the report.\n")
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
