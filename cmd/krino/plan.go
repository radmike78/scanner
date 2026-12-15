package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/cverecord"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/owner"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/ssvc"
	"github.com/radmike78/scanner/pkg/urgent"
	"github.com/radmike78/scanner/pkg/verify"
	"github.com/radmike78/scanner/pkg/vex"
)

// multiFlag collects a repeatable flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// planCmd turns a bundle into a plan of attack.
func planCmd(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to plan from")
	format := fs.String("format", "text", "text, markdown or json")
	detail := fs.Int("detail", 3, "how many actions to explain in full in text output")
	mission := fs.String("mission", "", "default SSVC mission and well-being impact for unlabelled workloads: low, medium or high")
	ownersPath := fs.String("owners", "", `owner map JSON: {"namespaces": {"payments": "team-payments"}, "default": "platform"}`)
	ownerDefault := fs.String("owner-default", "", "owner for anything nothing else assigns")
	ledgerPath := fs.String("ledger", "", "fast-lane ledger of acknowledged, mitigated and accepted findings")
	results := fs.String("results", ".krino", "directory krino verify wrote its fix-test results under")
	vexOut := fs.String("vex", "", "also write an OpenVEX document covering every finding here")
	vexAuthor := fs.String("vex-author", "", "the organisation making the VEX statements (required with --vex)")
	failOn := fs.String("fail-on", "", "exit non-zero when an action at or above this decision exists: act, attend, track*")
	failOverdue := fs.Bool("fail-on-overdue", false, "exit non-zero when any action is past its deadline")
	failUnsupported := fs.Bool("fail-on-unsupported", false, "exit non-zero when an OS release or toolchain is past the end of security support")
	failUnsigned := fs.Bool("fail-on-unsigned", false, "exit non-zero when an image's signature was not verified")
	allowGaps := fs.Bool("allow-gaps", false, "let --fail-on pass even when part of the inventory could not be read")
	enrich := fs.Bool("enrich", false, "fetch CVE records (CISA SSVC, CWE, CVSS) for findings the bundle has none for")
	dbDir := fs.String("db", defaultDBDir(), "cache directory for CVE records")
	offline := fs.Bool("offline", false, "with --enrich, use only cached CVE records")
	nowFlag := fs.String("now", "", "evaluate deadlines at this time (RFC3339), for reports and tests")
	var imports, k8s multiFlag
	fs.Var(&imports, "import", "another scanner's report to reconcile with Krino's (Trivy JSON, Grype JSON or SARIF); repeatable")
	fs.Var(&k8s, "k8s", "Kubernetes objects exported as JSON (kubectl get ... -o json), for exposure and blast radius; repeatable")
	fast := fastLaneFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !(fast.EPSSThreshold >= 0 && fast.EPSSThreshold <= 1) || fast.InternetWindow <= 0 || fast.InternalWindow <= 0 || fast.MaxLaneSize <= 0 {
		return fmt.Errorf("fast lane requires an EPSS threshold in [0,1], positive windows and positive max-lane")
	}

	if *path == "" {
		return fmt.Errorf("--bundle is required")
	}
	now := time.Now().UTC()
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fmt.Errorf("--now: %w", err)
		}
		now = t.UTC()
	}
	if *mission != "" {
		switch *mission {
		case "low", "medium", "high":
		default:
			return fmt.Errorf("--mission must be low, medium or high")
		}
	}

	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	if err := prepare(b, imports, k8s); err != nil {
		return err
	}

	corr := correlate.Correlate(&b.Graph, b.Batches)
	findings := corr.Apply(b.Findings)
	if *enrich {
		res := cverecord.Enrich(context.Background(), findings, cverecord.Options{CacheDir: *dbDir, Offline: *offline, Now: now})
		findings = cverecord.Apply(findings, res.Records)
		fmt.Fprintf(os.Stderr, "CVE records: %d read, %d gap(s)\n", len(res.Records), len(res.Gaps))
	}
	ranking := prioritize.DefaultPolicy()
	ranking.FastLane = fast
	scored := prioritize.Apply(findings, &b.Graph, ranking)

	resolver := owner.Resolver{Default: *ownerDefault}
	if *ownersPath != "" {
		raw, err := os.ReadFile(*ownersPath)
		if err != nil {
			return err
		}
		var m struct {
			Namespaces map[string]string `json:"namespaces"`
			Default    string            `json:"default"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("decode %s: %w", *ownersPath, err)
		}
		resolver.NamespaceOwners = m.Namespaces
		if resolver.Default == "" {
			resolver.Default = m.Default
		}
	}
	var ledger urgent.Ledger
	if *ledgerPath != "" {
		f, err := fileguard.Open(*ledgerPath, 64<<20, false)
		if err != nil {
			return err
		}
		ledger, err = urgent.LoadLedger(f)
		err = errors.Join(err, f.Close())
		if err != nil {
			return err
		}
	}

	pol := plan.DefaultPolicy()
	pol.FastLane = fast
	pol.Mission = *mission
	p := plan.Build(plan.Input{
		Findings: scored, Graph: &b.Graph, Candidates: b.Candidates,
		Owners: resolver, Ledger: ledger, Verified: loadResults(*results),
		Policy: pol, Now: now,
	})
	p.Agreement = agreement

	switch *format {
	case "text":
		if err := plan.WriteText(os.Stdout, p, now, *detail); err != nil {
			return err
		}
	case "markdown", "md":
		if err := plan.WriteMarkdown(os.Stdout, p, now); err != nil {
			return err
		}
	case "json":
		if err := writeJSON(p); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown format %q", *format)
	}

	if *vexOut != "" {
		if *vexAuthor == "" {
			return fmt.Errorf("--vex needs --vex-author: an unattributed VEX document asserts nothing")
		}
		if err := writeVEX(*vexOut, *vexAuthor, scored, p, b, corr, now); err != nil {
			return err
		}
	}

	if *failOn != "" && !*allowGaps {
		if err := gapGate(b.Graph.Assets); err != nil {
			return err
		}
	}
	if *failOn != "" {
		threshold := ssvc.Outcome(strings.ToLower(*failOn))
		if threshold.Rank() == 0 {
			return fmt.Errorf("--fail-on must be act, attend or track*")
		}
		n := 0
		for _, a := range p.Actions {
			if a.Decision.Rank() >= threshold.Rank() && a.Acknowledged == "" {
				n++
			}
		}
		if n > 0 {
			return fmt.Errorf("%d action(s) at or above %s", n, threshold.Label())
		}
	}
	if *failUnsupported && p.Totals.Unsupported > 0 {
		return fmt.Errorf("%d platform(s) are past the end of security support", p.Totals.Unsupported)
	}
	if *failUnsigned && p.Totals.Unsigned > 0 {
		return fmt.Errorf("%d image(s) have no verified signature", p.Totals.Unsigned)
	}
	if p.Totals.Malicious > 0 && *failOn != "" {
		return fmt.Errorf("%d malicious package(s) found", p.Totals.Malicious)
	}
	if *failOverdue && p.Totals.Overdue > 0 {
		return fmt.Errorf("%d action(s) are past their deadline", p.Totals.Overdue)
	}
	return nil
}

// writeVEX publishes the plan's conclusions: Krino's own not-affected
// findings with their evidence, vendor statements relayed as vendor
// statements, and every remaining finding as affected with what to do.
func writeVEX(path, author string, scored []finding.Finding, p *plan.Plan, b *bundle.Bundle, corr *correlate.Result, now time.Time) error {
	fs := make([]finding.Finding, len(scored))
	for i, f := range scored {
		if br, ok := p.Briefs[f.Key()]; ok && br.NotAffected != nil && f.VEX == nil {
			f.VEX = br.NotAffected
			if !strings.HasPrefix(f.VEX.Source, "krino") {
				f.VEX.Source = "krino plan"
			}
		}
		fs[i] = f
	}
	product := ""
	if len(b.Graph.Assets) > 0 {
		a := b.Graph.Assets[0]
		product = a.Source.Reference
		if a.Source.Digest != "" {
			product = "pkg:oci/" + filepath.Base(strings.Split(a.Source.Reference, ":")[0]) + "@" + a.Source.Digest
		}
	}
	if product == "" {
		product = "unknown"
	}
	doc, err := vex.Emit(fs, corr.Coverage, vex.Options{Inventory: &b.Graph, Author: author, ProductID: product, Now: now})
	if err != nil {
		return err
	}
	if err := fileguard.Replace(path, doc.Write); err != nil {
		return err
	}
	c := doc.Counts()
	fmt.Fprintf(os.Stderr, "VEX written to %s: %d affected, %d not affected, %d fixed\n", path, c[vex.StatusAffected], c[vex.StatusNotAffected], c[vex.StatusFixed])
	return nil
}

// loadResults reads the fix-test results krino verify saved.
func loadResults(dir string) map[string]*verify.Result {
	out := map[string]*verify.Result{}
	if dir == "" {
		dir = "."
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "fix-") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Mode().Perm()&0022 != 0 {
			continue
		}
		raw, err := fileguard.Read(filepath.Join(dir, e.Name(), "result.json"), 1<<20, true)
		if err != nil {
			continue
		}
		var r verify.Result
		if json.Unmarshal(raw, &r) == nil && r.FindingID != "" && r.EvidenceID != "" {
			if _, exists := out[r.EvidenceID]; exists {
				out[r.EvidenceID] = &verify.Result{Verdict: verify.VerdictInconclusive, Headline: "multiple records for this candidate require review"}
				continue
			}
			out[r.EvidenceID] = &r
		}
	}
	return out
}

// prepare folds other scanners' reports and cluster context into the bundle.
func prepare(b *bundle.Bundle, imports, k8s []string) error {
	if len(imports) > 0 {
		if err := importReports(b, imports); err != nil {
			return err
		}
	}
	if len(k8s) > 0 {
		if err := attachCluster(b, k8s); err != nil {
			return err
		}
	}
	return nil
}

// briefCmd prints the full brief for one finding.
func briefCmd(args []string) error {
	fs := flag.NewFlagSet("brief", flag.ContinueOnError)
	path := fs.String("bundle", "", "scan bundle to read")
	target := fs.String("finding", "", "finding key, id or CVE")
	mission := fs.String("mission", "", "default SSVC mission and well-being impact: low, medium or high")
	format := fs.String("format", "text", "text or json")
	var k8s multiFlag
	fs.Var(&k8s, "k8s", "Kubernetes objects exported as JSON; repeatable")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || *target == "" {
		return fmt.Errorf("--bundle and --finding are required")
	}
	b, err := bundle.Load(*path)
	if err != nil {
		return err
	}
	if err := prepare(b, nil, k8s); err != nil {
		return err
	}
	corr := correlate.Correlate(&b.Graph, b.Batches)
	scored := prioritize.Apply(corr.Apply(b.Findings), &b.Graph, prioritize.DefaultPolicy())
	f, ok := findTarget(scored, *target)
	if !ok {
		return fmt.Errorf("no finding matching %q in this bundle", *target)
	}
	br := brief.Build(f, &b.Graph, brief.Options{Mission: *mission})
	if *format == "json" {
		return writeJSON(br)
	}
	return writeBrief(br)
}

func writeBrief(b brief.Brief) error {
	p := func(format string, a ...any) { fmt.Printf(format, a...) }
	p("%s in %s\n\n", b.RuleID, b.Package)
	p("WHAT KIND OF FLAW\n  %s", b.Weakness.Name)
	if b.Weakness.Basis != "" {
		p(" (from %s)", b.Weakness.Basis)
	}
	p("\n")
	if b.Conditions != nil {
		c := b.Conditions
		p("  The attack needs: %s access, %s complexity, %s, user interaction %s\n", c.AttackVector, c.Complexity, privWords(c.PrivilegesRequired), c.UserInteraction)
	}
	p("\nIS ANYONE EXPLOITING IT?\n  %s\n", b.Exploited.Summary)
	for _, s := range b.Exploited.Sources {
		p("    source: %s\n", s)
	}
	p("\nCAN IT BE EXPLOITED HERE?\n  %s\n", b.Here.Summary)
	for _, c := range b.Here.Checks {
		mark := map[string]string{"met": "✓", "not_met": "✗", "unknown": "?"}[c.Result]
		p("    %s %-18s %s\n", mark, c.Name, c.Detail)
	}
	p("\nWHAT HAPPENS IF IT IS?\n  %s\n", b.Impact.Story)
	for _, a := range b.Impact.Amplifiers {
		p("    + %s\n", a)
	}
	for _, l := range b.Impact.Limits {
		p("    - %s\n", l)
	}
	if b.Impact.CIA != "" {
		p("    CVSS impact: %s\n", b.Impact.CIA)
	}
	d := b.Decision
	p("\nWHAT TO DO: %s (%s)\n", d.Outcome.Label(), d.Outcome.Meaning())
	for _, in := range []struct {
		name string
		in   ssvc.Input
	}{{"exploitation", d.Exploitation}, {"automatable", d.Automatable}, {"technical impact", d.TechnicalImpact}, {"mission", d.MissionImpact}} {
		assumed := ""
		if in.in.Assumed {
			assumed = " [assumed]"
		}
		p("    %-17s %-8s %s%s\n", in.name, in.in.Value, in.in.Source, assumed)
	}
	p("    decision table: %s\n", d.Table)
	if b.NotAffected != nil {
		p("\nNOT AFFECTED: %s — %s\n", b.NotAffected.Justification, b.NotAffected.Statement)
	}
	return nil
}

func privWords(p string) string {
	switch p {
	case "none":
		return "no privileges"
	case "":
		return "unknown privileges"
	}
	return p + " privileges"
}
