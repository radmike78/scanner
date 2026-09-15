// Package rebase answers the question a rebuild is actually asking: if I build
// this image on a newer base, what does it fix and what does it bring with it?
//
// The CSA's VulnOps guidance is explicit that in a high-discovery world the
// default response to a vulnerability in a containerised service should be an
// automated rebuild against a patched base image with a tested rollback path,
// rather than a human ticket. That default only works if the rebuild's effect
// is known before anyone commits to it — otherwise "rebuild on latest" is a
// coin flip that sometimes trades four findings for six.
//
// So this compares two real inventories: the image as it is, and the candidate
// as it would be. No guessing from version strings, no assuming a newer tag is
// better. Both sides are pulled and matched, and the answer is a list.
package rebase

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// Result is the effect of moving to a candidate image.
type Result struct {
	CurrentRef      string `json:"current_ref"`
	CurrentDigest   string `json:"current_digest"`
	CandidateRef    string `json:"candidate_ref"`
	CandidateDigest string `json:"candidate_digest"`

	// Clears are findings present now and absent in the candidate. Introduces
	// are the reverse — the half nobody reports, and the reason a rebuild
	// sometimes makes things worse.
	Clears     []finding.Finding `json:"clears"`
	Introduces []finding.Finding `json:"introduces"`
	Carried    []finding.Finding `json:"carried"`

	// PackagesChanged is what moved underneath, which is what a reviewer needs
	// to judge whether the application will still run.
	PackagesChanged []PackageChange `json:"packages_changed"`
	// Removed and Added packages change the shape of the image, not just its
	// versions, and are worth separating: a package that disappears takes its
	// findings with it permanently.
	PackagesRemoved []string `json:"packages_removed,omitempty"`
	PackagesAdded   []string `json:"packages_added,omitempty"`
}

// PackageChange is one package moving version.
type PackageChange struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

// Worthwhile reports whether the rebuild is a net improvement in findings that
// need action. A rebuild that clears twenty monitored findings and introduces
// one act-now finding is not progress, however good the totals look.
func (r Result) Worthwhile() (bool, string) {
	clearedUrgent := countActNow(r.Clears)
	introducedUrgent := countActNow(r.Introduces)

	switch {
	case introducedUrgent > clearedUrgent:
		return false, fmt.Sprintf("introduces %d finding(s) needing action and clears %d: this rebuild makes the urgent lane worse",
			introducedUrgent, clearedUrgent)
	case len(r.Introduces) > len(r.Clears):
		return false, fmt.Sprintf("clears %d finding(s) but introduces %d: check the new ones before taking this",
			len(r.Clears), len(r.Introduces))
	case len(r.Clears) == 0:
		return false, "clears nothing: the candidate carries the same findings, so a rebuild buys nothing here"
	default:
		return true, fmt.Sprintf("clears %d finding(s) (%d needing action) and introduces %d",
			len(r.Clears), clearedUrgent, len(r.Introduces))
	}
}

// Summary is the one-line verdict.
func (r Result) Summary() string {
	ok, why := r.Worthwhile()
	verdict := "not worth it"
	if ok {
		verdict = "worth taking"
	}
	return fmt.Sprintf("%s → %s: %s — %s", short(r.CurrentRef), short(r.CandidateRef), verdict, why)
}

// Compare diffs two already-scanned images. Both sides are real inventories
// matched against the same advisory data, so the difference is the rebuild's
// actual effect rather than an inference from tags.
func Compare(current, candidate *asset.Asset, currentFindings, candidateFindings []finding.Finding) Result {
	r := Result{
		CurrentRef:      current.Source.Reference,
		CurrentDigest:   current.Source.Digest,
		CandidateRef:    candidate.Source.Reference,
		CandidateDigest: candidate.Source.Digest,
	}

	// Findings are compared by rule and package name rather than by key,
	// because the asset id differs between the two images by construction.
	now := byRulePackage(currentFindings)
	then := byRulePackage(candidateFindings)

	for k, f := range now {
		if _, still := then[k]; still {
			r.Carried = append(r.Carried, f)
			continue
		}
		r.Clears = append(r.Clears, f)
	}
	for k, f := range then {
		if _, existed := now[k]; !existed {
			r.Introduces = append(r.Introduces, f)
		}
	}
	sortFindings(r.Clears)
	sortFindings(r.Introduces)
	sortFindings(r.Carried)

	curPkgs := packageVersions(current)
	candPkgs := packageVersions(candidate)
	for name, from := range curPkgs {
		to, ok := candPkgs[name]
		switch {
		case !ok:
			r.PackagesRemoved = append(r.PackagesRemoved, name)
		case from != to:
			r.PackagesChanged = append(r.PackagesChanged, PackageChange{Name: name, From: from, To: to})
		}
	}
	for name := range candPkgs {
		if _, ok := curPkgs[name]; !ok {
			r.PackagesAdded = append(r.PackagesAdded, name)
		}
	}
	sort.Strings(r.PackagesRemoved)
	sort.Strings(r.PackagesAdded)
	sort.Slice(r.PackagesChanged, func(i, j int) bool { return r.PackagesChanged[i].Name < r.PackagesChanged[j].Name })
	return r
}

// Tags lists the tags a repository publishes, so a caller can see what newer
// bases exist. Choosing between them is left to a person or a policy: tag
// conventions vary so wildly between publishers that a scanner picking "the
// newest" on its own would be guessing with a confident face.
func Tags(ctx context.Context, ref string, keychain authn.Keychain) ([]string, error) {
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	if keychain == nil {
		keychain = authn.DefaultKeychain
	}
	tags, err := remote.List(parsed.Context(),
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(keychain),
	)
	if err != nil {
		return nil, fmt.Errorf("list tags for %s: %w", parsed.Context().RepositoryStr(), err)
	}
	sort.Strings(tags)
	return tags, nil
}

func byRulePackage(fs []finding.Finding) map[string]finding.Finding {
	out := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		pkg := ""
		if f.Package != nil {
			pkg = f.Package.Name
		}
		out[f.RuleID+"|"+pkg] = f
	}
	return out
}

func packageVersions(a *asset.Asset) map[string]string {
	out := make(map[string]string, len(a.Packages))
	for _, p := range a.Packages {
		out[p.Type+"/"+p.Name] = p.Version
	}
	return out
}

func countActNow(fs []finding.Finding) int {
	var n int
	for _, f := range fs {
		if f.Score != nil && f.Score.Action == finding.ActionAct {
			n++
		}
	}
	return n
}

func sortFindings(fs []finding.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		si, sj := 0.0, 0.0
		if fs[i].Score != nil {
			si = fs[i].Score.Value
		}
		if fs[j].Score != nil {
			sj = fs[j].Score.Value
		}
		if si != sj {
			return si > sj
		}
		return fs[i].RuleID < fs[j].RuleID
	})
}

func short(ref string) string {
	if i := strings.LastIndex(ref, "/"); i >= 0 && len(ref) > 40 {
		return ref[i+1:]
	}
	return ref
}
