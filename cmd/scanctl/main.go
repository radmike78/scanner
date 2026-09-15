// Command scanctl runs the correlation and prioritization stages over a scan
// bundle. It is the demoable slice of the pipeline: inventory and runtime
// events in, a ranked and justified finding list out.
//
// Collection (registry pulls, /proc rootfs walks, libguestfs mounts) and
// matching (OSV, Red Hat CSAF, distro advisories) are separate commands that do
// not exist yet; see docs/roadmap.md. They produce the bundle this consumes.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/radmike78/scanner/pkg/assistant"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/remediate"
	"github.com/radmike78/scanner/pkg/report"
)

var version = "0.0.1-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "scanctl:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return fmt.Errorf("a subcommand is required")
	}
	switch args[0] {
	case "score":
		return score(args[1:])
	case "feeds":
		return feeds(args[1:])
	case "explain":
		return explain(args[1:])
	case "validate":
		return validate(args[1:])
	case "version":
		fmt.Println(version)
		return nil
	case "-h", "--help", "help":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `scanctl — correlate and prioritize scan results

  scanctl score    --bundle FILE [--policy FILE] [--format text|sarif|json]
  scanctl feeds    --bundle FILE [--due]
  scanctl explain  --bundle FILE [--about TEXT] [--question TEXT] [--include-suppressed]
  scanctl validate --bundle FILE
  scanctl version
`)
}

func score(args []string) error {
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	policyPath := fs.String("policy", "", "prioritization policy JSON (defaults built in)")
	format := fs.String("format", "text", "text, sarif or json")
	failOn := fs.String("fail-on", "", "exit non-zero when any finding lands in this action bucket (act_now, schedule)")
	failStale := fs.Bool("fail-on-stale", false, "exit non-zero when the vulnerability data is past its staleness budget")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}

	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	policy := prioritize.DefaultPolicy()
	if *policyPath != "" {
		raw, err := os.ReadFile(*policyPath)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &policy); err != nil {
			return fmt.Errorf("decode policy: %w", err)
		}
	}

	corr := correlate.Correlate(&b.Graph, b.Batches)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, policy)
	// Feed state is only assessed when the bundle recorded it. No recorded
	// state means this pipeline stage did not report on its data sources, which
	// is a different thing from data sources that never synced — and reporting
	// the second when we only know the first would cry wolf on every scan.
	var freshness *feed.Report
	if len(b.Feeds) > 0 {
		r := feed.Assess(feed.DefaultSources(), b.Feeds, time.Now())
		freshness = &r
	}

	switch *format {
	case "text":
		estate := report.Survey(&b.Graph)
		plans := buildPlans(b, scored, corr)
		if err := report.WriteText(os.Stdout, report.Input{
			Findings: scored, Coverage: corr.Coverage, Feeds: freshness,
			Estate: &estate, Plans: plans,
		}); err != nil {
			return err
		}
	case "sarif":
		if err := writeJSON(report.BuildSARIF(scored, version)); err != nil {
			return err
		}
	case "json":
		if err := writeJSON(map[string]any{
			"estate":    report.Survey(&b.Graph),
			"summary":   report.Summarize(scored),
			"coverage":  corr.Coverage,
			"freshness": freshness,
			"findings":  scored,
		}); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *failStale {
		if freshness == nil {
			return fmt.Errorf("--fail-on-stale: this bundle records no feed state, so data freshness cannot be verified")
		}
		if blocking := freshness.Blocking(); len(blocking) > 0 {
			return fmt.Errorf("%s", freshness.Summary())
		}
	}
	if *failOn != "" {
		s := report.Summarize(scored)
		switch *failOn {
		case "act_now":
			if s.Act > 0 {
				return fmt.Errorf("%d finding(s) require action", s.Act)
			}
		case "schedule":
			if s.Act+s.Schedule > 0 {
				return fmt.Errorf("%d finding(s) at or above schedule", s.Act+s.Schedule)
			}
		default:
			return fmt.Errorf("unknown --fail-on value %q", *failOn)
		}
	}
	return nil
}

// explain emits the grounded context an assistant answers from, plus the system
// prompt that constrains it. Keeping this a separate, inspectable artifact is
// deliberate: an operator can read exactly what would be sent to a model before
// wiring one up, and can pipe it into whichever model their organization allows
// rather than one this tool chose for them.
func explain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	about := fs.String("about", "", "restrict context to a CVE, package or asset")
	question := fs.String("question", "", "the question to answer")
	withSuppressed := fs.Bool("include-suppressed", false, "include suppressed findings, for \"why am I not seeing X\" questions")
	limit := fs.Int("limit", assistant.DefaultMaxFindings, "maximum findings to include")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}
	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	policy := prioritize.DefaultPolicy()
	corr := correlate.Correlate(&b.Graph, b.Batches)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, policy)

	pack := assistant.Build(scored, &b.Graph, corr.Coverage, assistant.PolicyCard{
		ActThreshold:      policy.ActThreshold,
		ScheduleThreshold: policy.ScheduleThreshold,
		TrustVEX:          policy.TrustVEX,
		Weights: map[string]float64{
			"exploit":      policy.Weights.Exploit,
			"reachability": policy.Weights.Reachability,
			"exposure":     policy.Weights.Exposure,
			"impact":       policy.Weights.Impact,
		},
	}, assistant.Options{
		Question:          *question,
		Focus:             *about,
		MaxFindings:       *limit,
		IncludeSuppressed: *withSuppressed,
	})

	return writeJSON(map[string]any{
		"system_prompt": assistant.SystemPrompt,
		"tools":         assistant.Tools(),
		"context":       pack,
	})
}

// feeds reports how current the vulnerability data is. Staleness is a silent
// failure otherwise: the scan runs, the report looks normal, and the advisory
// that would have mattered simply is not in the database.
// buildPlans turns each finding's candidate fix into remediation options,
// reusing the runtime evidence that already drove its ranking: whether the code
// loads at all, and for how long it was watched, are exactly the facts that
// decide whether an upgrade is mechanical, reviewable or a gamble.
func buildPlans(b *bundle.Bundle, scored []finding.Finding, corr *correlate.Result) map[string][]remediate.Option {
	if len(b.Candidates) == 0 {
		return nil
	}
	idx := b.Graph.ByID()
	plans := map[string][]remediate.Option{}
	for _, f := range scored {
		c, ok := b.Candidates[f.Key()]
		if !ok {
			continue
		}
		cov := corr.Coverage[f.Asset]
		usage := remediate.Usage{
			Observed:    cov.Observed,
			Loaded:      f.Reachability != finding.ReachabilityUnobserved && f.Reachability != finding.ReachabilityInstalled,
			WindowHours: cov.Duration().Hours(),
		}
		plans[f.Key()] = remediate.Plan(f, idx[f.Asset], c, usage)
	}
	return plans
}

func feeds(args []string) error {
	fs := flag.NewFlagSet("feeds", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle whose feed state to read")
	due := fs.Bool("due", false, "list the sources that should be updated now instead")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var states []feed.State
	if *path != "" {
		b, err := bundle.Load(*path)
		if err != nil {
			return err
		}
		states = b.Feeds
	}
	sources := feed.DefaultSources()
	now := time.Now()

	if *due {
		for _, s := range feed.Due(sources, states, now) {
			fmt.Printf("%-18s %-12s every %-6s %s\n", s.ID, s.Kind, s.Cadence, s.Notes)
		}
		return nil
	}

	rep := feed.Assess(sources, states, now)
	fmt.Println(rep.Summary())
	fmt.Println()
	for _, a := range rep.Assessments {
		mark := " "
		if a.Blocking() {
			mark = "!"
		}
		fmt.Printf("%s %-18s %-12s %s\n", mark, a.Source.ID, a.Status, a.Message)
	}
	return nil
}

func validate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to validate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}
	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	events := 0
	for _, batch := range b.Batches {
		events += len(batch.Events)
	}
	fmt.Printf("ok: %d asset(s), %d batch(es), %d event(s), %d finding(s)\n",
		len(b.Graph.Assets), len(b.Batches), events, len(b.Findings))
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
