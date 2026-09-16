// Package autofix joins the pieces into the loop that actually moves the
// absorption rate: detect that a newer base exists, quantify what rebuilding on
// it would clear, prove the result still works, and open a reviewable pull
// request with the evidence attached.
//
// The prescribed default response to a vulnerability in a containerised service
// is an automated rebuild against a patched base image with a tested rollback
// path, rather than a human ticket. Everything here exists to make that default
// safe enough to trust, because the failure mode of automated remediation is
// not that it does nothing — it is that it floods reviewers with unverified
// changes, and a queue of unproven pull requests is the same problem as a queue
// of unread findings wearing a different hat.
//
// So the flow is gated, and the gates fail closed. A rebuild that cannot be
// proven does not become a pull request; it becomes a proposal marked unproven,
// which a human opts into. Nothing here merges anything.
package autofix

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/rebase"
	"github.com/radmike78/scanner/pkg/verify"
)

// Stage is how far the loop got before it stopped.
type Stage string

const (
	StageQuantified Stage = "quantified" // both images scanned and compared
	StageProven     Stage = "proven"     // the candidate was built and exercised
	StageProposed   Stage = "proposed"   // a reviewable change was produced
	StageBlocked    Stage = "blocked"    // a gate refused, with reasons
)

// Gate is the policy the loop is held to. The defaults are deliberately
// conservative: this is a system that writes changes to other people's
// software.
type Gate struct {
	// RequireNetImprovement refuses a rebuild that clears less than it
	// introduces, or that makes the urgent lane worse.
	RequireNetImprovement bool
	// RequireProof refuses to propose a change that was not built and run.
	// Turning it off is legitimate — a laptop without a container engine, an
	// air-gapped build host — but the proposal is then marked unproven and says
	// so in its own pull request body.
	RequireProof bool
	// AllowWarnings accepts a verification that passed with warnings. Off means
	// only a clean pass proceeds.
	AllowWarnings bool
	// RequireBaseline refuses to propose when there was no runtime baseline to
	// compare the candidate against, because behavioural regressions would not
	// have been caught.
	RequireBaseline bool
	// MaxProposals bounds how many changes one run may produce. Unverified
	// patch volume is a liability that looks like progress, so the loop is
	// rate-limited by design rather than by accident.
	MaxProposals int
}

// DefaultGate is what an unattended run should use.
func DefaultGate() Gate {
	return Gate{
		RequireNetImprovement: true,
		RequireProof:          true,
		AllowWarnings:         true,
		RequireBaseline:       false,
		MaxProposals:          5,
	}
}

// Input is everything the loop needs about one image and its candidate.
type Input struct {
	Current           *asset.Asset
	CurrentFindings   []finding.Finding
	Candidate         *asset.Asset
	CandidateFindings []finding.Finding

	// Verification is the result of building and running the candidate. Nil
	// means it was not attempted.
	Verification *verify.Result

	// SourceContainerfile is the application's own build file and its path in
	// the repository. Without it there is no patch to propose: rebasing means
	// editing the file that names the base image.
	SourceContainerfile string
	ContainerfilePath   string

	// ScanSnapshot and FeedSnapshot record what the decision was made against,
	// so the same conclusion can be reached again later.
	ScanSnapshot string
	FeedSnapshot string
}

// Decision is whether to propose, and why.
type Decision struct {
	Stage    Stage    `json:"stage"`
	Proceed  bool     `json:"proceed"`
	Reasons  []string `json:"reasons"`
	Blockers []string `json:"blockers,omitempty"`
	// Unproven marks a decision that proceeded without verification, which the
	// proposal then declares rather than hiding.
	Unproven bool          `json:"unproven,omitempty"`
	Impact   rebase.Result `json:"impact"`
}

// Evaluate runs the gates.
func Evaluate(in Input, gate Gate) Decision {
	d := Decision{Stage: StageQuantified}
	d.Impact = rebase.Compare(in.Current, in.Candidate, in.CurrentFindings, in.CandidateFindings)

	worthwhile, why := d.Impact.Worthwhile()
	if worthwhile {
		d.Reasons = append(d.Reasons, why)
	} else if gate.RequireNetImprovement {
		d.Blockers = append(d.Blockers, why)
	} else {
		d.Reasons = append(d.Reasons, "net improvement not required by policy: "+why)
	}

	switch {
	case in.Verification == nil && gate.RequireProof:
		d.Blockers = append(d.Blockers,
			"the candidate was not built and run, so nothing here is proven — run with a container engine available, or accept an unproven proposal deliberately")
	case in.Verification == nil:
		d.Unproven = true
		d.Reasons = append(d.Reasons, "proceeding without proof by policy: the candidate was never built or started")
	default:
		d.Stage = StageProven
		switch in.Verification.Verdict {
		case verify.VerdictPass:
			d.Reasons = append(d.Reasons, "candidate built, carries the fix, started cleanly and passed its smoke test")
		case verify.VerdictPassWithWarnings:
			if gate.AllowWarnings {
				d.Reasons = append(d.Reasons, "candidate worked, with warnings: "+in.Verification.Headline)
			} else {
				d.Blockers = append(d.Blockers, "verification passed only with warnings, and policy requires a clean pass: "+in.Verification.Headline)
			}
		case verify.VerdictInconclusive:
			d.Blockers = append(d.Blockers, "verification did not complete, so the candidate is untested rather than broken: "+in.Verification.Headline)
		default:
			d.Blockers = append(d.Blockers, "the candidate failed verification: "+in.Verification.Headline)
		}

		if gate.RequireBaseline && !in.Verification.Baseline.Comparable {
			d.Blockers = append(d.Blockers,
				"no runtime baseline existed to compare the candidate against, so a behavioural regression would not have been caught")
		}
	}

	if in.SourceContainerfile == "" {
		d.Blockers = append(d.Blockers,
			"no Containerfile was supplied, so there is no change to propose: rebasing means editing the file that names the base image")
	}

	if len(d.Blockers) > 0 {
		d.Stage = StageBlocked
		return d
	}
	d.Proceed = true
	d.Stage = StageProposed
	return d
}

// Proposal is a reviewable change, ready to become a pull request.
type Proposal struct {
	Branch        string    `json:"branch"`
	Title         string    `json:"title"`
	Body          string    `json:"body"`
	Path          string    `json:"path"`
	Contents      string    `json:"contents"`
	CommitMessage string    `json:"commit_message"`
	Rollback      Rollback  `json:"rollback"`
	CreatedAt     time.Time `json:"created_at"`
	Unproven      bool      `json:"unproven,omitempty"`
}

// Rollback is the tested way back. A change proposed without one is a change
// nobody should merge unattended.
type Rollback struct {
	// PreviousRef and PreviousDigest pin exactly what was running, so reverting
	// is redeploying a known artifact rather than rebuilding and hoping.
	PreviousRef    string `json:"previous_ref"`
	PreviousDigest string `json:"previous_digest"`
	// Command is what to run to go back.
	Command string `json:"command"`
	// Verified is true when the candidate was actually exercised, which is what
	// makes the forward path safe enough to need the backward one rarely.
	Verified bool `json:"verified"`
}

// Propose builds the change. It never writes anything: the caller decides
// whether this becomes a branch, a pull request, or a file somebody reads.
func Propose(in Input, d Decision, now time.Time) (*Proposal, error) {
	if !d.Proceed {
		return nil, fmt.Errorf("blocked: %s", strings.Join(d.Blockers, "; "))
	}
	newBase := in.Candidate.Source.Reference
	if in.Candidate.Source.Digest != "" {
		// Pinning by digest is the whole point: a tag that moves under you
		// turns a reviewed change into an unreviewed one.
		newBase = pinned(in.Candidate.Source.Reference, in.Candidate.Source.Digest)
	}

	p := &Proposal{
		Branch:    fmt.Sprintf("krino/rebase-%s", now.UTC().Format("20060102-1504")),
		Title:     fmt.Sprintf("Rebuild on %s: clears %d finding(s)", short(in.Candidate.Source.Reference), len(d.Impact.Clears)),
		Path:      in.ContainerfilePath,
		Contents:  verify.RebaseContainerfile(in.SourceContainerfile, newBase),
		CreatedAt: now.UTC(),
		Unproven:  d.Unproven,
		Rollback: Rollback{
			PreviousRef:    in.Current.Source.Reference,
			PreviousDigest: in.Current.Source.Digest,
			Command:        fmt.Sprintf("git revert %s  # then redeploy %s", "<this commit>", pinned(in.Current.Source.Reference, in.Current.Source.Digest)),
			Verified:       in.Verification != nil,
		},
	}
	p.Body = body(in, d, p)
	p.CommitMessage = commitMessage(in, d)
	return p, nil
}

func body(in Input, d Decision, p *Proposal) string {
	var b strings.Builder

	if d.Unproven {
		b.WriteString("> **This change was not built or run.** It is a measured comparison of two images,\n")
		b.WriteString("> not a tested rebuild. Verify it before merging.\n\n")
	}

	fmt.Fprintf(&b, "Rebuilds on `%s`.\n\n", short(in.Candidate.Source.Reference))
	fmt.Fprintf(&b, "**Clears %d finding(s), introduces %d.** %d finding(s) are unaffected and remain open.\n\n",
		len(d.Impact.Clears), len(d.Impact.Introduces), len(d.Impact.Carried))

	if len(d.Impact.Clears) > 0 {
		b.WriteString("### Cleared\n\n| Finding | Action | Package |\n| --- | --- | --- |\n")
		for i, f := range d.Impact.Clears {
			if i == 20 {
				fmt.Fprintf(&b, "| … | | and %d more |\n", len(d.Impact.Clears)-20)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", f.RuleID, action(f), pkgLabel(f))
		}
		b.WriteString("\n")
	}

	if len(d.Impact.Introduces) > 0 {
		b.WriteString("### Introduced by this change\n\n")
		b.WriteString("These arrive with the new base and are the reason to read this diff rather than rubber-stamp it.\n\n")
		b.WriteString("| Finding | Action | Package |\n| --- | --- | --- |\n")
		for _, f := range d.Impact.Introduces {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", f.RuleID, action(f), pkgLabel(f))
		}
		b.WriteString("\n")
	}

	if n := len(d.Impact.PackagesChanged); n > 0 {
		fmt.Fprintf(&b, "### %d package(s) move\n\n", n)
		for i, c := range d.Impact.PackagesChanged {
			if i == 15 {
				fmt.Fprintf(&b, "- … and %d more\n", n-15)
				break
			}
			fmt.Fprintf(&b, "- `%s` %s → %s\n", c.Name, c.From, c.To)
		}
		b.WriteString("\n")
	}
	if len(d.Impact.PackagesAdded) > 0 {
		fmt.Fprintf(&b, "Added: %s\n\n", strings.Join(d.Impact.PackagesAdded, ", "))
	}
	if len(d.Impact.PackagesRemoved) > 0 {
		fmt.Fprintf(&b, "Removed: %s — their findings go with them permanently.\n\n", strings.Join(d.Impact.PackagesRemoved, ", "))
	}

	b.WriteString("### Evidence\n\n")
	if in.Verification != nil {
		fmt.Fprintf(&b, "Verification: **%s** — %s\n\n", in.Verification.Verdict, in.Verification.Headline)
		for _, s := range in.Verification.Steps {
			mark := "x"
			switch {
			case s.Skipped:
				mark = "-"
			case !s.OK:
				mark = " "
			}
			line := s.Name
			if s.Detail != "" {
				line += " — " + s.Detail
			}
			fmt.Fprintf(&b, "- [%s] %s\n", mark, line)
		}
		b.WriteString("\n")
		if in.Verification.Baseline.Comparable || in.Verification.Baseline.Summary() != "" {
			fmt.Fprintf(&b, "Behaviour: %s\n\n", in.Verification.Baseline.Summary())
		}
	} else {
		b.WriteString("The candidate was not built or run. Nothing below has been demonstrated.\n\n")
	}

	b.WriteString("### Rollback\n\n")
	fmt.Fprintf(&b, "The previous image is pinned at `%s`. Reverting this commit and redeploying that digest\n",
		pinned(p.Rollback.PreviousRef, p.Rollback.PreviousDigest))
	b.WriteString("restores exactly what was running — a known artifact, not a rebuild.\n\n")

	b.WriteString("---\n\n")
	if in.ScanSnapshot != "" {
		fmt.Fprintf(&b, "Scan `%s`", in.ScanSnapshot)
		if in.FeedSnapshot != "" {
			fmt.Fprintf(&b, " · advisory data `%s`", in.FeedSnapshot)
		}
		b.WriteString("\n")
	}
	b.WriteString("Generated by krino. The comparison is between two real inventories, not inferred from tags.\n")
	return b.String()
}

func commitMessage(in Input, d Decision) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Rebuild on %s\n\n", short(in.Candidate.Source.Reference))
	fmt.Fprintf(&b, "Clears %d finding(s) and introduces %d, measured by scanning both images\n",
		len(d.Impact.Clears), len(d.Impact.Introduces))
	fmt.Fprintf(&b, "rather than inferred from version tags. %d package(s) move.\n", len(d.Impact.PackagesChanged))
	if in.Verification != nil {
		fmt.Fprintf(&b, "\nVerified: %s — %s\n", in.Verification.Verdict, in.Verification.Headline)
	} else {
		b.WriteString("\nNot verified: the candidate was not built or run.\n")
	}
	return b.String()
}

// Summary is the one-line outcome for a log or a run report.
func (d Decision) Summary() string {
	if !d.Proceed {
		return fmt.Sprintf("%s: %s", d.Stage, strings.Join(d.Blockers, "; "))
	}
	note := ""
	if d.Unproven {
		note = " (unproven)"
	}
	return fmt.Sprintf("%s%s: %s", d.Stage, note, strings.Join(d.Reasons, "; "))
}

// Limit applies the run's proposal cap, keeping the highest-value changes.
// Rate-limiting is a feature: a reviewer who receives thirty machine-written
// pull requests reads none of them.
func Limit(proposals []*Proposal, impacts []Decision, max int) []*Proposal {
	if max <= 0 || len(proposals) <= max {
		return proposals
	}
	type pair struct {
		p *Proposal
		n int
	}
	pairs := make([]pair, 0, len(proposals))
	for i, p := range proposals {
		n := 0
		if i < len(impacts) {
			n = len(impacts[i].Impact.Clears)
		}
		pairs = append(pairs, pair{p, n})
	}
	sort.SliceStable(pairs, func(i, j int) bool { return pairs[i].n > pairs[j].n })
	out := make([]*Proposal, 0, max)
	for i := 0; i < max; i++ {
		out = append(out, pairs[i].p)
	}
	return out
}

func pinned(ref, digest string) string {
	if digest == "" {
		return ref
	}
	if i := strings.IndexAny(ref, ":@"); i > 0 && strings.Contains(ref[i:], "@") {
		return ref
	}
	base := ref
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		base = ref[:i]
	}
	return base + "@" + digest
}

func action(f finding.Finding) string {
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

func short(ref string) string {
	if i := strings.LastIndex(ref, "/"); i >= 0 && len(ref) > 40 {
		return ref[i+1:]
	}
	return ref
}
