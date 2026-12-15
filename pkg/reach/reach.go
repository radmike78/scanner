// Package reach answers, without running anything, whether the vulnerable
// code is in the program at all.
//
// For Go this is a strong question to be able to answer. Go advisories name
// the vulnerable functions, and the Go linker drops every function nothing
// can call. So if a program's function names — including the ones the
// compiler inlined — contain none of the vulnerable functions, the flaw is
// not reachable in that program, whatever version of the module it records.
// That is the same evidence govulncheck's binary mode uses.
//
// It is not proof the code is safe when it IS present: present means callable,
// not called. Present findings keep their place in the plan; only absent ones
// are set aside, and they are set aside with a VEX statement that says why,
// so anyone can check the claim.
package reach

import (
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// Source names this analysis in VEX statements and reports.
const Source = finding.StaticSource

// Check sets Code on every Go finding for the asset and returns the findings.
// When every program carrying the module lacks every vulnerable function, the
// finding also gets a not_affected VEX statement with the justification
// vulnerable_code_not_present — unless it already carries a VEX statement,
// which is never overwritten.
func Check(a *asset.Asset, findings []finding.Finding) []finding.Finding {
	if a == nil {
		return findings
	}
	bins := map[string]asset.Binary{}
	for _, b := range a.Binaries {
		if _, duplicate := bins[b.Path]; duplicate || strings.TrimSpace(b.Path) == "" || b.Language != "go" || b.FunctionCount != len(b.Functions) {
			bins[b.Path] = asset.Binary{}
			continue
		}
		bins[b.Path] = b
	}
	pkgs := map[string]asset.Package{}
	for _, p := range a.Packages {
		if _, duplicate := pkgs[p.ID]; duplicate || p.ID == "" {
			pkgs[p.ID] = asset.Package{}
			continue
		}
		pkgs[p.ID] = p
	}

	out := make([]finding.Finding, len(findings))
	for i, f := range findings {
		out[i] = f
		if f.Asset != a.ID || f.Package == nil || f.Package.Type != "golang" {
			continue
		}
		if v := f.VEX; v != nil && v.Status == finding.VEXNotAffected && (v.Source == Source || v.Source == "krino static analysis") {
			out[i].VEX = nil
			if f.Score != nil && f.Score.Action == finding.ActionSuppress {
				out[i].Score = nil
			}
		}
		p := pkgs[f.Package.PackageID]
		cp := &finding.CodePresence{Verdict: finding.CodeUnknown, Detail: "missing or ambiguous Go package evidence"}
		if p.Type == "golang" && p.Name == f.Package.Name && (f.Package.Version == "" || f.Package.Version == p.Version) {
			cp = presence(f, p, bins)
			if cp.Verdict == finding.CodeAbsent && (a.Partial || len(a.Gaps) > 0) {
				cp.Verdict = finding.CodeUnknown
				cp.Detail = "incomplete asset inventory cannot establish absence"
			}
		}
		out[i].Code = cp
		if cp.Verdict == finding.CodeAbsent && out[i].VEX == nil {
			out[i].VEX = &finding.VEX{
				Status:        finding.VEXNotAffected,
				Justification: "vulnerable_code_not_present",
				Statement:     cp.Detail,
				Source:        Source,
				IssuedAt:      a.CollectedAt,
			}
		}
	}
	return out
}

func presence(f finding.Finding, p asset.Package, bins map[string]asset.Binary) *finding.CodePresence {
	cp := &finding.CodePresence{Binaries: append([]string(nil), p.Locations...)}
	if len(f.Symbols) == 0 {
		cp.Verdict = finding.CodeUnknown
		cp.Detail = "the advisory does not name the vulnerable functions, so only the module version can be judged"
		return cp
	}
	for _, s := range f.Symbols {
		if strings.TrimSpace(s) != s || s == "" {
			cp.Verdict = finding.CodeUnknown
			cp.Detail = "invalid advisory function name"
			return cp
		}
	}
	if len(p.Locations) == 0 {
		cp.Verdict = finding.CodeUnknown
		cp.Detail = "the package has no linked binary locations, so the vulnerable functions cannot be ruled out"
		return cp
	}
	var unreadable, vendored []string
	for _, loc := range p.Locations {
		b, ok := bins[loc]
		if !ok || len(b.Functions) == 0 {
			unreadable = append(unreadable, loc)
			continue
		}
		names := normalized(b.Functions)
		if names == nil {
			unreadable = append(unreadable, loc)
			continue
		}
		for _, sym := range f.Symbols {
			for _, form := range forms(sym) {
				if names[form] {
					cp.Found = appendUnique(cp.Found, sym)
				}
				// The standard library compiles in its own copies of some
				// golang.org/x packages, named vendor/golang.org/x/....
				// Strictly that is a different copy from the module the
				// advisory names, but it is the same code under the same
				// name, and "not affected" must never be claimed while it
				// is in the program.
				if names["vendor/"+form] {
					cp.Found = appendUnique(cp.Found, sym)
					vendored = append(vendored, "vendor/"+form)
				}
			}
		}
	}
	sort.Strings(cp.Found)
	switch {
	case len(cp.Found) > 0:
		cp.Verdict = finding.CodePresent
		cp.Detail = fmt.Sprintf("the vulnerable code is compiled in: %s", strings.Join(short(cp.Found), ", "))
		if len(vendored) > 0 {
			cp.Detail += " (as the standard library's own copy, " + vendored[0] + ", which may need a Go upgrade rather than a module upgrade)"
		}
	case len(unreadable) > 0:
		cp.Verdict = finding.CodeUnknown
		cp.Detail = "the function table of " + strings.Join(unreadable, ", ") + " could not be read, so the vulnerable functions cannot be ruled out"
	default:
		cp.Verdict = finding.CodeAbsent
		cp.Detail = fmt.Sprintf("none of the vulnerable functions (%s) is in %s: the Go linker removed them because nothing can call them",
			strings.Join(short(f.Symbols), ", "), strings.Join(cp.Binaries, ", "))
	}
	return cp
}

// forms are the names one advisory symbol can have in a function table: the
// pointer-receiver form QualifySymbol produces, and the value-receiver form.
func forms(sym string) []string {
	out := []string{sym}
	if i := strings.Index(sym, ".(*"); i >= 0 {
		rest := sym[i+3:]
		if j := strings.Index(rest, ")."); j >= 0 {
			out = append(out, sym[:i]+"."+rest[:j]+"."+rest[j+2:])
		}
	}
	return out
}

// normalized strips generic instantiation markers, so a generic function
// "pkg.F[...]" or method "pkg.(*T[...]).M" matches the advisory's "pkg.F".
func normalized(fns map[string]bool) map[string]bool {
	out := make(map[string]bool, len(fns))
	for n, present := range fns {
		if !present || strings.TrimSpace(n) == "" {
			return nil
		}
		out[strings.ReplaceAll(n, "[...]", "")] = true
	}
	return out
}

// short trims long module paths to the last path element, for readable
// report lines: "golang.org/x/net/html.Parse" becomes "html.Parse".
func short(syms []string) []string {
	out := make([]string, 0, len(syms))
	for _, s := range syms {
		if i := strings.LastIndex(s, "/"); i >= 0 {
			s = s[i+1:]
		}
		out = append(out, s)
	}
	return out
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}
