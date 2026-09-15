package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/remediate"
)

// Summary is the headline. The number that matters is Act, not Total: a report
// whose first line is a four-digit finding count trains people to close the tab.
type Summary struct {
	Total      int `json:"total"`
	Act        int `json:"act_now"`
	Schedule   int `json:"schedule"`
	Monitor    int `json:"monitor"`
	Suppressed int `json:"suppressed"`
	// Unobserved counts findings on assets with no runtime coverage. It is
	// reported prominently because it bounds how much the ranking can be
	// trusted: heavy unobserved counts mean the agent is not deployed where it
	// needs to be.
	Unobserved int `json:"unobserved"`
	// Drift counts findings on packages that exist in a running asset but not
	// in the image it was built from.
	Drift int `json:"drift"`
}

// Summarize counts findings by action.
func Summarize(findings []finding.Finding) Summary {
	var s Summary
	for _, f := range findings {
		s.Total++
		if f.Reachability == finding.ReachabilityUnobserved {
			s.Unobserved++
		}
		if f.Score == nil {
			continue
		}
		switch f.Score.Action {
		case finding.ActionAct:
			s.Act++
		case finding.ActionSchedule:
			s.Schedule++
		case finding.ActionMonitor:
			s.Monitor++
		case finding.ActionSuppress:
			s.Suppressed++
		}
	}
	return s
}

// Input is everything a report needs. Feed freshness is part of it rather than
// an optional extra: a finding list means nothing without the age of the data
// it was matched against, and stale data fails silently.
type Input struct {
	Findings []finding.Finding
	Coverage map[string]correlate.Coverage
	Feeds    *feed.Report
	// Plans are remediation options keyed by finding.Key(). A finding with a
	// plan prints what to do, what it might break and how to prove it; a
	// finding without one prints nothing rather than "upgrade to 1.2.3".
	Plans map[string][]remediate.Option
	// Estate shapes the wording. Absent, the report simply omits the inventory
	// line rather than guessing at what was scanned.
	Estate *Estate
}

// WriteText renders a terminal report: the headline, then the act-now findings
// with their reasoning, then a short accounting of what was set aside and why.
func WriteText(w io.Writer, in Input) error {
	findings, cov := in.Findings, in.Coverage
	s := Summarize(findings)
	if in.Estate != nil {
		fmt.Fprintf(w, "Scanned %s\n", in.Estate.Describe())
	}
	fmt.Fprintf(w, "%d findings — %d to act on now, %d to schedule, %d monitored, %d suppressed\n",
		s.Total, s.Act, s.Schedule, s.Monitor, s.Suppressed)
	if s.Unobserved > 0 {
		fmt.Fprintf(w, "%d finding(s) sit on assets with no runtime coverage; their reachability is unknown, not safe\n", s.Unobserved)
	}
	if lossy := lossyAssets(cov); len(lossy) > 0 {
		fmt.Fprintf(w, "runtime data for %s was incomplete (agent shed load): absence of evidence there proves nothing\n", strings.Join(lossy, ", "))
	}
	if learning := learningAssets(cov); len(learning) > 0 {
		fmt.Fprintf(w, "agents for %s are still in learn mode: collecting a baseline, routing no alerts\n", strings.Join(learning, ", "))
	}
	if in.Feeds != nil {
		fmt.Fprintln(w, in.Feeds.Summary())
		for _, a := range in.Feeds.Blocking() {
			fmt.Fprintf(w, "  ! %s\n", a.Message)
		}
	}

	ranked := make([]finding.Finding, len(findings))
	copy(ranked, findings)
	sort.SliceStable(ranked, func(i, j int) bool {
		return scoreOf(ranked[i]) > scoreOf(ranked[j])
	})

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "\nSCORE\tACTION\tRULE\tPACKAGE\tREACHABILITY\tASSET")
	for _, f := range ranked {
		if f.Score != nil && f.Score.Action == finding.ActionSuppress {
			continue
		}
		fmt.Fprintf(tw, "%.1f\t%s\t%s\t%s\t%s\t%s\n",
			scoreOf(f), actionOf(f), f.RuleID, pkgLabel(f), or(string(f.Reachability), "unknown"), f.Asset)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	// Reasoning is printed for everything a human is expected to look at. The
	// value of the ranking is the explanation, not the number.
	for _, action := range []finding.Action{finding.ActionAct, finding.ActionSchedule, finding.ActionMonitor} {
		for _, f := range ranked {
			if f.Score == nil || f.Score.Action != action {
				continue
			}
			fmt.Fprintf(w, "\n[%s] %s on %s (%.1f)\n", action, f.RuleID, pkgLabel(f), f.Score.Value)
			for _, r := range f.Score.Reason {
				fmt.Fprintf(w, "  - %s\n", r)
			}
			if plan := in.Plans[f.Key()]; len(plan) > 0 {
				writePlan(w, plan)
				continue
			}
			switch {
			case f.FixedVersion != "" && isWindowsServicing(f):
				fmt.Fprintf(w, "  → fix: apply the Microsoft update that brings this system to %s; on a container image that means rebuilding on a newer base tag, not patching in place\n", f.FixedVersion)
			case f.FixedVersion != "" && f.Drift:
				fmt.Fprintf(w, "  → fix: upgrade to %s in whatever installs it at runtime; a new image will not help\n", f.FixedVersion)
			case f.FixedVersion != "":
				fmt.Fprintf(w, "  → fix: upgrade to %s and redeploy\n", f.FixedVersion)
			case f.FixState == finding.FixStateWontFix:
				fmt.Fprintf(w, "  → no fix is coming; the decision is mitigate or accept, not patch\n")
			}
		}
	}

	suppressed := 0
	for _, f := range ranked {
		if f.Score != nil && f.Score.Action == finding.ActionSuppress {
			suppressed++
		}
	}
	if suppressed > 0 {
		fmt.Fprintf(w, "\nSet aside (%d):\n", suppressed)
		for _, f := range ranked {
			if f.Score == nil || f.Score.Action != finding.ActionSuppress {
				continue
			}
			fmt.Fprintf(w, "  %s on %s — %s\n", f.RuleID, pkgLabel(f), strings.Join(f.Score.Reason, "; "))
		}
	}
	return nil
}

// writePlan renders the remediation options. The recommended one leads, with
// its compatibility verdict and the evidence for it; alternatives follow as one
// line each, because "upgrade or accept" is a false choice when removing an
// unused package is also on the table.
func writePlan(w io.Writer, plan []remediate.Option) {
	for i, o := range plan {
		if i == 0 {
			fmt.Fprintf(w, "  → %s\n", o.Title)
			fmt.Fprintf(w, "    compatibility: %s\n", o.Risk)
			for _, r := range o.Reasons {
				if r.Source != "" {
					fmt.Fprintf(w, "      · %s (%s)\n", r.Detail, r.Source)
					continue
				}
				fmt.Fprintf(w, "      · %s\n", r.Detail)
			}
			for _, c := range o.Consequences {
				fmt.Fprintf(w, "      ! %s\n", c)
			}
			for _, s := range o.Verification {
				mark := "manual"
				if s.Automated {
					mark = "automated"
				}
				fmt.Fprintf(w, "      %s: %s — %s\n", mark, s.Name, s.Detail)
			}
			continue
		}
		fmt.Fprintf(w, "    or: %s (%s)\n", o.Title, o.Risk)
	}
}

// isWindowsServicing reports whether remediation is a Windows servicing action
// rather than a package upgrade. Telling someone to "upgrade the package" for a
// Windows component is advice they cannot act on.
func isWindowsServicing(f finding.Finding) bool {
	if f.Package == nil {
		return false
	}
	switch f.Package.Type {
	case "windows-update", "windows-component", "msi":
		return true
	}
	return false
}

func scoreOf(f finding.Finding) float64 {
	if f.Score == nil {
		return 0
	}
	return f.Score.Value
}

func actionOf(f finding.Finding) string {
	if f.Score == nil {
		return "unscored"
	}
	return string(f.Score.Action)
}

func pkgLabel(f finding.Finding) string {
	if f.Package == nil {
		return "-"
	}
	return f.Package.Name + " " + f.Package.Version
}

func lossyAssets(cov map[string]correlate.Coverage) []string {
	var out []string
	for id, c := range cov {
		if c.Lossy {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func learningAssets(cov map[string]correlate.Coverage) []string {
	var out []string
	for id, c := range cov {
		if c.LearnMode {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
