// Package admission decides whether an image may run, from its most recent
// scan: the decision function behind krino admit (a Kubernetes validating
// admission webhook) and the verdicts krino scan --registry prints.
//
// An image that was never scanned is unknown, not clean: by default it is
// refused when enforcing, the same rule the rest of Krino applies to gaps.
package admission

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/correlate"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/modelfile"
	"github.com/radmike78/scanner/pkg/prioritize"
	"github.com/radmike78/scanner/pkg/reeval"
)

// Decision is the outcome for one image.
type Decision string

const (
	Allow Decision = "allow"
	Warn  Decision = "warn" // admitted, with the reasons shown to whoever deployed it
	Deny  Decision = "deny"
)

// Policy says what refuses an image.
type Policy struct {
	// Enforce refuses images that fail; otherwise they are admitted with a
	// warning (audit mode, the safe way to start).
	Enforce bool `json:"enforce"`
	// BlockOn is the plan action that refuses an image: "act" (findings to
	// act on now, the default), "schedule" (also those to schedule), or
	// "none" (never on findings).
	BlockOn string `json:"block_on"`
	// Unscanned is what happens to an image with no scan: "deny" (default),
	// "warn" or "allow".
	Unscanned string `json:"unscanned"`
	// BlockGaps refuses images whose scan could not read everything.
	BlockGaps bool `json:"block_gaps"`
	// MaxAge refuses images whose last match is older than this, because
	// a stale result says nothing about CVEs published since. Zero turns
	// it off; krino reeval refreshes matches without rescanning.
	MaxAge time.Duration `json:"max_age"`
	// UnreadModels is what happens to an image holding an AI model file
	// in a format that can run code when loaded, which Krino could not
	// read: "deny" (default), "warn" or "allow". What such a file would
	// do is not known, and not known is not the same as safe.
	UnreadModels string `json:"unread_models"`
}

// DefaultPolicy refuses act-now findings and unscanned images when
// enforcing, and warns about them otherwise.
func DefaultPolicy() Policy {
	return Policy{BlockOn: "act", Unscanned: "deny", MaxAge: 7 * 24 * time.Hour, UnreadModels: "deny"}
}

// Verdict is the decision for one image with its reasons.
type Verdict struct {
	Image     string    `json:"image"`
	Digest    string    `json:"digest,omitempty"`
	Scanned   bool      `json:"scanned"`
	MatchedAt time.Time `json:"matched_at,omitempty"`
	Act       int       `json:"act"`
	Schedule  int       `json:"schedule"`
	Gaps      int       `json:"gaps"`
	// Credentials counts credentials found in the image whose form leaves
	// no doubt, and SignsOfHarm things with no ordinary reason to be there.
	Credentials int `json:"credentials,omitempty"`
	SignsOfHarm int `json:"signs_of_harm,omitempty"`
	// UnsafeModels counts AI model files that would run commands when
	// loaded or that differ from what their signature says was signed,
	// and UnreadModels those that can run code and could not be read.
	UnsafeModels int `json:"model_files_unsafe,omitempty"`
	UnreadModels int `json:"model_files_not_checked,omitempty"`
	// Top names the findings that decided it, most urgent first.
	Top      []string `json:"top,omitempty"`
	Decision Decision `json:"decision"`
	Reasons  []string `json:"reasons,omitempty"`
}

// Evaluate decides for one image from its stored record (nil when the
// image was never scanned).
func Evaluate(image, digest string, rec *reeval.Record, p Policy, now time.Time) Verdict {
	v := Verdict{Image: image, Digest: digest, Decision: Allow}
	fail := func(reason string) {
		v.Reasons = append(v.Reasons, reason)
		if p.Enforce {
			v.Decision = Deny
		} else if v.Decision == Allow {
			v.Decision = Warn
		}
	}
	if rec == nil {
		switch p.Unscanned {
		case "allow":
			v.Reasons = append(v.Reasons, "not scanned by Krino; allowed by policy")
		case "warn":
			v.Decision = Warn
			v.Reasons = append(v.Reasons, "not scanned by Krino: its vulnerabilities are unknown")
		default:
			fail("not scanned by Krino: its vulnerabilities are unknown, which is not the same as none")
		}
		return v
	}
	v.Scanned = true
	v.MatchedAt = rec.MatchedAt
	v.Gaps = len(rec.Asset.Gaps)

	g := asset.Graph{Assets: []asset.Asset{rec.Asset}}
	scored := prioritize.Apply(correlate.Correlate(&g, nil).Apply(rec.Findings), &g, prioritize.DefaultPolicy())
	type hit struct {
		f     finding.Finding
		score float64
	}
	var act, sched []hit
	for _, f := range scored {
		if f.Score == nil {
			continue
		}
		switch f.Score.Action {
		case finding.ActionAct:
			act = append(act, hit{f, f.Score.Value})
		case finding.ActionSchedule:
			sched = append(sched, hit{f, f.Score.Value})
		}
	}
	v.Act, v.Schedule = len(act), len(sched)
	sort.Slice(act, func(i, j int) bool { return act[i].score > act[j].score })
	sort.Slice(sched, func(i, j int) bool { return sched[i].score > sched[j].score })
	name := func(h hit) string {
		pkg := ""
		if h.f.Package != nil {
			pkg = " in " + h.f.Package.Name + " " + h.f.Package.Version
			if h.f.FixedVersion != "" {
				pkg += " (fixed in " + h.f.FixedVersion + ")"
			}
		}
		return h.f.RuleID + pkg
	}
	// One line per CVE: openssl and openssl-libs from one build are one
	// flaw to the person reading why their deployment was refused.
	seenCVE := map[string]bool{}
	top := func(hs []hit) {
		for _, h := range hs {
			if len(v.Top) >= 3 {
				return
			}
			if !seenCVE[h.f.RuleID] {
				seenCVE[h.f.RuleID] = true
				v.Top = append(v.Top, name(h))
			}
		}
	}
	top(act)

	switch p.BlockOn {
	case "none":
	case "schedule":
		if n := len(act) + len(sched); n > 0 {
			top(sched)
			fail(fmt.Sprintf("%d finding(s) to act on or schedule: %s", n, strings.Join(v.Top, "; ")))
		}
	default:
		if len(act) > 0 {
			fail(fmt.Sprintf("%d finding(s) to act on now: %s", len(act), strings.Join(v.Top, "; ")))
		}
	}
	// Neither of these is a CVE, and both are reasons not to run an image:
	// a credential anyone who pulls it can read, and a sign that something
	// was put there to do harm. They are refused wherever findings are.
	if f := rec.Asset.Facts; f != nil && p.BlockOn != "none" {
		for _, h := range f.Secrets {
			if h.Confidence == contentscan.Confirmed {
				v.Credentials++
			}
		}
		v.SignsOfHarm = len(f.Suspicious)
		if v.SignsOfHarm > 0 {
			fail(fmt.Sprintf("%d sign(s) that something was put in the image to do harm: %s in %s", v.SignsOfHarm, f.Suspicious[0].What, f.Suspicious[0].Path))
		}
		if v.Credentials > 0 {
			fail(fmt.Sprintf("%d credential(s) stored in the image, readable by anyone who can pull it: replace and remove them", v.Credentials))
		}
	}
	// AI model files. One that would run commands, or that is not the file
	// its signature covers, is refused wherever findings are. One that
	// could run code and was not read is refused unless the policy says
	// otherwise: a check that passes what it could not read is no check.
	if f := rec.Asset.Facts; f != nil && len(f.Models) > 0 {
		var runs, unread []string
		for _, m := range f.Models {
			switch {
			case m.Risk == modelfile.RunsCommands:
				runs = append(runs, m.Path)
			case m.Risk == modelfile.CanRunCode && !m.Inspected:
				unread = append(unread, m.Path)
			}
		}
		var changed []string
		for name, c := range modelfile.Cover(f.ModelSignatures, f.Models) {
			if c.State == modelfile.Differs {
				changed = append(changed, name)
			}
		}
		sort.Strings(changed)
		v.UnsafeModels, v.UnreadModels = len(runs)+len(changed), len(unread)
		if p.BlockOn != "none" {
			if len(runs) > 0 {
				fail(fmt.Sprintf("%d AI model file(s) would run commands when loaded: %s", len(runs), runs[0]))
			}
			if len(changed) > 0 {
				fail(fmt.Sprintf("%d AI model file(s) differ from what the signature in the image says was signed: %s", len(changed), changed[0]))
			}
		}
		if len(unread) > 0 {
			why := fmt.Sprintf("%d AI model file(s) can run code when loaded and could not be read, so what they would do is not known: %s", len(unread), unread[0])
			switch p.UnreadModels {
			case "allow":
			case "warn":
				v.Reasons = append(v.Reasons, why)
				if v.Decision == Allow {
					v.Decision = Warn
				}
			default:
				fail(why + " (use a format that cannot carry code, or set --unread-models)")
			}
		}
	}
	if p.BlockGaps && len(rec.Asset.Gaps) > 0 {
		fail("part of the image could not be checked: " + rec.Asset.Gaps[0])
	}
	if p.MaxAge > 0 && now.Sub(rec.MatchedAt) > p.MaxAge {
		fail(fmt.Sprintf("last checked %s ago, longer than the %s policy allows: run krino reeval", now.Sub(rec.MatchedAt).Round(time.Hour), p.MaxAge))
	}
	return v
}

// Index finds stored records by digest: an image's own manifest digest or
// the multi-architecture index it was pulled through, which is what a tag
// resolves to.
type Index struct {
	mu     sync.RWMutex
	byHash map[string]*reeval.Record
	loaded time.Time
}

// NewIndex indexes records.
func NewIndex(recs []*reeval.Record) *Index {
	ix := &Index{byHash: map[string]*reeval.Record{}, loaded: time.Now()}
	for _, r := range recs {
		for _, d := range []string{r.Asset.Source.Digest, r.Asset.Source.IndexDigest} {
			if d == "" {
				continue
			}
			if prev, ok := ix.byHash[d]; !ok || r.MatchedAt.After(prev.MatchedAt) {
				ix.byHash[d] = r
			}
		}
	}
	return ix
}

// Lookup returns the record for a digest, or nil.
func (ix *Index) Lookup(digest string) *reeval.Record {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.byHash[digest]
}

// Replace swaps in freshly loaded records.
func (ix *Index) Replace(n *Index) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.byHash, ix.loaded = n.byHash, n.loaded
}

// Len is the number of digests indexed.
func (ix *Index) Len() int {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return len(ix.byHash)
}
