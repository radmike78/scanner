package plan

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/ssvc"
)

// Assumptions counts the SSVC inputs Krino had to assume rather than read,
// so the report can say how much of the plan rests on defaults.
func (p *Plan) Assumptions() []string {
	counts := map[string]int{}
	for _, b := range p.Briefs {
		if b.NotAffected != nil {
			continue
		}
		if b.Decision.MissionImpact.Assumed {
			counts["mission and well-being impact was assumed medium (label workloads krino.dev/mission=low|medium|high, or pass --mission)"]++
		}
		if b.Decision.Automatable.Assumed {
			counts["whether the attack can be automated was assumed yes (no CVSS vector or CISA assessment)"]++
		}
		if b.Decision.TechnicalImpact.Assumed {
			counts["technical impact was assumed total (no CVSS vector or CISA assessment)"]++
		}
	}
	var out []string
	for k, n := range counts {
		out = append(out, fmt.Sprintf("%d finding(s): %s", n, k))
	}
	sort.Strings(out)
	return out
}

// WriteText renders the plan for a terminal.
func WriteText(w io.Writer, p *Plan, now time.Time, detail int) error {
	bw := &errWriter{w: w}
	bw.printf("PLAN OF ATTACK  %s\n", strings.Join(p.Assets, ", "))
	bw.printf("%d findings → %d action(s) · %d not exploitable here · %d suppressed\n",
		p.Totals.Findings, p.Totals.Actions, p.Totals.NotAffected, p.Totals.Suppressed)
	if p.Totals.Actions > 0 {
		bw.printf("The first %d action(s) close %.0f%% of what is left · %s · %d overdue\n",
			min(3, p.Totals.Actions), p.Totals.TopThreeCloses*100, decisionLine(p.Totals.ByDecision), p.Totals.Overdue)
	}
	bw.printf("\n")

	for i, a := range p.Actions {
		bw.printf("%2d  %-7s %s   %s\n", a.Rank, strings.ToUpper(a.Decision.Label()), dueLine(a, now), a.Title)
		test := a.TestDetail
		if a.Tested != "" {
			test = a.Tested + ": " + a.TestDetail
		}
		if a.Kind == remediate.KindAccept {
			bw.printf("    covers %d (%s) · owner %s\n", a.Closes, mixLine(a.Mix), ownerLine(a))
		} else {
			bw.printf("    closes %d (%s) · owner %s · change risk %s · fix test: %s\n",
				a.Closes, mixLine(a.Mix), ownerLine(a), a.Risk, test)
		}
		if i < detail {
			tw := tabwriter.NewWriter(bw, 0, 4, 2, ' ', 0)
			fmt.Fprintf(tw, "    Why this rank\t%s\n", a.Why)
			fmt.Fprintf(tw, "    Exploited?\t%s\n", a.Exploited)
			fmt.Fprintf(tw, "    Exploitable here?\t%s\n", a.Here)
			fmt.Fprintf(tw, "    If exploited\t%s\n", a.IfExploited)
			if len(a.Steps) > 0 {
				fmt.Fprintf(tw, "    Packages\t%s\n", strings.Join(firstN(a.Steps, 6), ", "))
			}
			if a.Scanners != "" {
				fmt.Fprintf(tw, "    Scanners\t%s\n", a.Scanners)
			}
			b := p.Briefs[a.Lead]
			fmt.Fprintf(tw, "    Decided by\t%s · exploitation %s, automatable %s, technical impact %s, mission %s%s\n",
				b.Decision.Outcome.Label(), b.Decision.Exploitation.Value, b.Decision.Automatable.Value,
				b.Decision.TechnicalImpact.Value, b.Decision.MissionImpact.Value, assumedMark(b.Decision))
			fmt.Fprintf(tw, "    Lead finding\t%s in %s · key %s\n", b.RuleID, b.Package, a.Lead)
			fmt.Fprintf(tw, "    Due because\t%s\n", a.DueReason)
			_ = tw.Flush() // errors are captured by bw
		}
		bw.printf("\n")
	}

	if len(p.SupplyChain) > 0 {
		bw.printf("SUPPLY CHAIN AND LIFECYCLE\n")
		for _, l := range p.SupplyChain {
			bw.printf("  %s\n", l)
		}
		bw.printf("\n")
	}
	if len(p.Agreement) > 0 {
		bw.printf("SCANNER AGREEMENT\n")
		for _, l := range p.Agreement {
			bw.printf("  %s\n", l)
		}
		bw.printf("\n")
	}
	if len(p.NotAffected) > 0 {
		bw.printf("NOT EXPLOITABLE HERE (%d): set aside with a reason; publish them with --vex\n", len(p.NotAffected))
		for _, n := range firstExcluded(p.NotAffected, 12) {
			bw.printf("  %-18s %-22s %s\n", n.RuleID, n.Package, n.Reason)
		}
		if len(p.NotAffected) > 12 {
			bw.printf("  … and %d more (see --format json)\n", len(p.NotAffected)-12)
		}
		bw.printf("\n")
	}
	if as := p.Assumptions(); len(as) > 0 {
		bw.printf("ASSUMPTIONS\n")
		for _, a := range as {
			bw.printf("  %s\n", a)
		}
		bw.printf("\n")
	}
	if len(p.Gaps) > 0 {
		bw.printf("GAPS: what could not be checked\n")
		for _, g := range p.Gaps {
			bw.printf("  %s\n", g)
		}
	}
	return bw.err
}

// WriteMarkdown renders the plan for a ticket, a pull request or a wiki.
func WriteMarkdown(w io.Writer, p *Plan, now time.Time) error {
	bw := &errWriter{w: w}
	bw.printf("# Plan of attack: %s\n\n", strings.Join(p.Assets, ", "))
	bw.printf("%d findings become **%d actions**. %d are not exploitable here and %d were suppressed. ",
		p.Totals.Findings, p.Totals.Actions, p.Totals.NotAffected, p.Totals.Suppressed)
	if p.Totals.Actions > 0 {
		bw.printf("The first %d actions close %.0f%% of the rest. Decisions: %s. Overdue: %d.\n\n",
			min(3, p.Totals.Actions), p.Totals.TopThreeCloses*100, decisionLine(p.Totals.ByDecision), p.Totals.Overdue)
	} else {
		bw.printf("\n\n")
	}
	bw.printf("| # | Decision | Due | Action | Closes | Exploitable here | Owner | Fix test |\n|---|---|---|---|---|---|---|---|\n")
	for _, a := range p.Actions {
		test := a.Tested
		if test == "" {
			test = "not tested"
		}
		bw.printf("| %d | %s | %s | %s | %d | %s | %s | %s |\n", a.Rank, a.Decision.Label(), dueLine(a, now),
			md(a.Title), a.Closes, a.Exploitable, md(ownerLine(a)), test)
	}
	bw.printf("\n")
	for _, a := range p.Actions {
		b := p.Briefs[a.Lead]
		bw.printf("## %d. %s\n\n", a.Rank, md(a.Title))
		bw.printf("- **Decision:** %s (%s), %s\n", a.Decision.Label(), a.Decision.Meaning(), dueLine(a, now))
		bw.printf("- **Why this rank:** %s\n", md(a.Why))
		bw.printf("- **Exploited anywhere?** %s\n", md(a.Exploited))
		bw.printf("- **Exploitable here?** %s\n", md(a.Here))
		bw.printf("- **If exploited:** %s\n", md(a.IfExploited))
		if a.Scanners != "" {
			bw.printf("- **Scanners:** %s\n", md(a.Scanners))
		}
		bw.printf("- **Closes:** %d finding(s): %s\n", a.Closes, md(strings.Join(firstN(a.CVEs, 10), ", ")))
		if len(a.Steps) > 0 {
			bw.printf("- **Packages:** %s\n", md(strings.Join(a.Steps, ", ")))
		}
		bw.printf("- **SSVC inputs:** exploitation %s (%s); automatable %s (%s); technical impact %s (%s); mission %s (%s)\n",
			b.Decision.Exploitation.Value, md(b.Decision.Exploitation.Source),
			b.Decision.Automatable.Value, md(b.Decision.Automatable.Source),
			b.Decision.TechnicalImpact.Value, md(b.Decision.TechnicalImpact.Source),
			b.Decision.MissionImpact.Value, md(b.Decision.MissionImpact.Source))
		bw.printf("- **Owner:** %s · **change risk:** %s · **fix test:** %s\n\n", md(ownerLine(a)), a.Risk, md(orText(a.Tested+" "+a.TestDetail, "not tested")))
	}
	if len(p.SupplyChain) > 0 {
		bw.printf("## Supply chain and lifecycle\n\n")
		for _, l := range p.SupplyChain {
			bw.printf("- %s\n", md(l))
		}
		bw.printf("\n")
	}
	if len(p.Agreement) > 0 {
		bw.printf("## Scanner agreement\n\n")
		for _, l := range p.Agreement {
			bw.printf("- %s\n", md(l))
		}
		bw.printf("\n")
	}
	if len(p.NotAffected) > 0 {
		bw.printf("## Not exploitable here\n\n| Finding | Package | Justification | Reason |\n|---|---|---|---|\n")
		for _, n := range p.NotAffected {
			bw.printf("| %s | %s | %s | %s |\n", n.RuleID, md(n.Package), n.Justification, md(n.Reason))
		}
		bw.printf("\n")
	}
	if as := p.Assumptions(); len(as) > 0 {
		bw.printf("## Assumptions\n\n")
		for _, a := range as {
			bw.printf("- %s\n", md(a))
		}
		bw.printf("\n")
	}
	if len(p.Gaps) > 0 {
		bw.printf("## Gaps\n\n")
		for _, g := range p.Gaps {
			bw.printf("- %s\n", md(g))
		}
	}
	return bw.err
}

func assumedMark(d ssvc.Decision) string {
	var a []string
	for name, in := range map[string]ssvc.Input{"mission": d.MissionImpact, "automatable": d.Automatable, "impact": d.TechnicalImpact} {
		if in.Assumed {
			a = append(a, name)
		}
	}
	if len(a) == 0 {
		return ""
	}
	sort.Strings(a)
	return " (assumed: " + strings.Join(a, ", ") + ")"
}

func decisionLine(by map[string]int) string {
	var parts []string
	for _, o := range []ssvc.Outcome{ssvc.Act, ssvc.Attend, ssvc.TrackStar, ssvc.Track} {
		if n := by[o.Label()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, o.Label()))
		}
	}
	return strings.Join(parts, ", ")
}

func mixLine(mix map[string]int) string {
	var parts []string
	for _, o := range []ssvc.Outcome{ssvc.Act, ssvc.Attend, ssvc.TrackStar, ssvc.Track} {
		if n := mix[o.Label()]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, o.Label()))
		}
	}
	return strings.Join(parts, ", ")
}

func dueLine(a Action, now time.Time) string {
	if a.Acknowledged != "" {
		return "acknowledged (" + a.Acknowledged + ")"
	}
	left := a.DueAt.Sub(now)
	verb := "due"
	if a.Kind == remediate.KindAccept {
		verb = "review by"
	}
	if left < 0 {
		if strings.Contains(a.DueReason, "KEV") {
			return "OVERDUE: CISA's KEV deadline was " + a.DueAt.UTC().Format("2006-01-02")
		}
		return "OVERDUE by " + human(-left)
	}
	return verb + " " + a.DueAt.UTC().Format("2006-01-02 15:04") + " UTC (in " + human(left) + ")"
}

func human(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

func ownerLine(a Action) string {
	if a.Owner.Owner == "" {
		return "unassigned"
	}
	if !a.Owner.Confident {
		return a.Owner.Owner + " (guessed from " + string(a.Owner.Source) + ")"
	}
	return a.Owner.Owner
}

func firstN(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(append([]string{}, in[:n]...), fmt.Sprintf("and %d more", len(in)-n))
}

func firstExcluded(in []Excluded, n int) []Excluded {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func md(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

func orText(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return strings.TrimSpace(s)
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, args...)
	}
}
