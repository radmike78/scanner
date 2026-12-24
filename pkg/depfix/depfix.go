// Package depfix turns what a scan found in an application's libraries
// into the change that fixes it at the source: new version numbers in the
// files the application's build reads.
//
// It changes version numbers and nothing else. A file's comments, order
// and spacing are kept as they were, so the change a person reviews is the
// change that was made. Where it cannot tell what a line means, such as a
// version held in a variable or a requirement pinned by hash, it leaves
// the line alone and says so.
package depfix

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/remediate"
)

// Want is one library to move to a version.
type Want struct {
	// Type is the kind of library: python, npm, java or golang.
	Type string
	// Name is the library's name as the scan recorded it. A Java library
	// is group:artifact.
	Name string
	// From is the version that was scanned, and To the one to move to.
	From, To string
	// Closes are the vulnerabilities the move closes, and Remain those in
	// the same library that it leaves open because they are fixed only in
	// a new major version.
	Closes, Remain []string
}

// Choose works out, for each library with a published fix, the version to
// move to. When closing everything would mean a new major version, the
// move stays on the version line in use and Remain lists what that leaves:
// nobody is moved to a new major version by a tool. allowMajor takes the
// whole fix instead.
func Choose(findings []finding.Finding, allowMajor bool) []Want {
	type key struct{ typ, name, version string }
	groups := map[key][]finding.Finding{}
	var order []key
	for _, f := range findings {
		if f.Package == nil || f.FixedVersion == "" || f.Category != finding.CategoryVulnerability {
			continue
		}
		switch f.Package.Type {
		case "python", "pypi", "npm", "java", "maven":
		case "golang":
			// The Go standard library comes with the compiler, not from
			// a file that names a version of it.
			if f.Package.Name == "stdlib" {
				continue
			}
		default:
			continue
		}
		k := key{f.Package.Type, f.Package.Name, f.Package.Version}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}
	var out []Want
	for _, k := range order {
		fs := groups[k]
		lead, ok := remediate.HighestFix(fs)
		if !ok {
			continue
		}
		w := Want{Type: k.typ, Name: k.name, From: k.version, To: lead.FixedVersion}
		all := map[string]bool{}
		for _, f := range fs {
			all[f.RuleID] = true
		}
		closes := all
		if d := remediate.Delta(k.version, lead.FixedVersion); d != remediate.DeltaPatch && d != remediate.DeltaMinor && !allowMajor {
			to, ids, ok := remediate.WithinLine(fs)
			if !ok {
				// Nothing closes without a new major version. That is
				// a decision for a person, and is reported as one.
				w.To = ""
				for id := range all {
					w.Remain = append(w.Remain, id)
				}
				sort.Strings(w.Remain)
				out = append(out, w)
				continue
			}
			w.To, closes = to, map[string]bool{}
			for _, id := range ids {
				closes[id] = true
			}
		}
		for id := range all {
			if closes[id] {
				w.Closes = append(w.Closes, id)
			} else {
				w.Remain = append(w.Remain, id)
			}
		}
		sort.Strings(w.Closes)
		sort.Strings(w.Remain)
		out = append(out, w)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Type+out[i].Name < out[j].Type+out[j].Name })
	return out
}

// Applied is one change made to one file.
type Applied struct {
	Want
	// Line is where the change was made.
	Line int
	// Was is the version the file asked for before.
	Was string
}

// Candidate reports whether a file is one this package knows how to
// change, by its name.
func Candidate(p string) bool {
	base := strings.ToLower(path.Base(p))
	switch base {
	case "package.json", "pom.xml", "pyproject.toml", "build.gradle", "build.gradle.kts", "go.mod":
		return true
	}
	return strings.HasSuffix(base, ".txt") && (strings.HasPrefix(base, "requirements") || strings.HasPrefix(base, "constraints"))
}

// Files says, for a message, which files this package changes.
const Files = "requirements files, pyproject.toml, package.json, pom.xml, build.gradle and go.mod"

// Apply makes the wanted changes to one file and returns the new contents.
// notes say what was seen and left alone, and why.
func Apply(p, contents string, wants []Want) (after string, applied []Applied, notes []string) {
	base := strings.ToLower(path.Base(p))
	switch {
	case base == "package.json":
		return editLines(contents, wants, "npm", npmLine)
	case base == "pom.xml":
		return editPom(contents, wants)
	case base == "pyproject.toml":
		return editPyproject(contents, wants)
	case base == "build.gradle", base == "build.gradle.kts":
		return editGradle(contents, wants)
	case base == "go.mod":
		return editGoMod(contents, wants)
	case strings.HasSuffix(base, ".txt"):
		return editLines(contents, wants, "python", pipLine)
	}
	return contents, nil, nil
}

func kind(t string) string {
	switch t {
	case "pypi":
		return "python"
	case "maven":
		return "java"
	}
	return t
}

// lineEdit looks at one line. It returns the library the line names, the
// version it asks for, the line with a new version put in, and whether the
// line pins one exact version that can be changed. why says, for a line
// that names a wanted library and cannot be changed, what stops it.
type lineEdit func(line string) (name, version string, with func(string) string, ok bool, why string)

func editLines(contents string, wants []Want, typ string, read lineEdit) (string, []Applied, []string) {
	byName := map[string]Want{}
	for _, w := range wants {
		if kind(w.Type) == typ && w.To != "" {
			byName[normal(typ, w.Name)] = w
		}
	}
	if len(byName) == 0 {
		return contents, nil, nil
	}
	var applied []Applied
	var notes []string
	lines := strings.SplitAfter(contents, "\n")
	for i, line := range lines {
		name, version, with, ok, why := read(line)
		w, wanted := byName[normal(typ, name)]
		if name == "" || !wanted {
			continue
		}
		if !ok {
			notes = append(notes, fmt.Sprintf("line %d: %s is not changed: %s", i+1, w.Name, why))
			continue
		}
		// Only ever forwards. A file that already asks for the fixed
		// version, or a later one, is right as it is.
		if match.Compare(typ, version, w.To) >= 0 {
			continue
		}
		lines[i] = with(w.To)
		applied = append(applied, Applied{Want: w, Line: i + 1, Was: version})
	}
	return strings.Join(lines, ""), applied, notes
}

// normal puts a library's name in the form names are compared in.
func normal(typ, name string) string {
	if typ == "python" {
		// PEP 503: case and runs of - _ . do not tell names apart.
		return strings.ToLower(pepSeparators.ReplaceAllString(name, "-"))
	}
	return name
}

var pepSeparators = regexp.MustCompile(`[-_.]+`)

// A requirement line: name, optional extras, one == pin, then anything
// else on the line (an environment marker, a comment).
var pipPin = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9._, -]*\])?(\s*==\s*)([A-Za-z0-9][A-Za-z0-9.!+_-]*)(\s*(?:[;#].*)?)(\r?\n?)$`)
var pipName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([<>=!~].*)?$`)

func pipLine(line string) (string, string, func(string) string, bool, string) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "-") {
		return "", "", nil, false, ""
	}
	if strings.Contains(line, "--hash") || strings.HasSuffix(strings.TrimRight(line, "\r\n"), "\\") {
		if m := pipName.FindStringSubmatch(strings.SplitN(strings.TrimRight(line, "\\\r\n "), " --hash", 2)[0]); m != nil {
			return m[1], "", nil, false, "it is pinned by hash, and the hashes of the new version have to come from your own build (pip-compile or similar)"
		}
		return "", "", nil, false, ""
	}
	if m := pipPin.FindStringSubmatch(line); m != nil {
		return m[2], m[5], func(to string) string { return m[1] + m[2] + m[3] + m[4] + to + m[6] + m[7] }, true, ""
	}
	if m := pipName.FindStringSubmatch(strings.SplitN(strings.TrimRight(line, "\r\n"), "#", 2)[0]); m != nil {
		if m[3] == "" {
			return m[1], "", nil, false, "the file does not hold it to a version, so the version installed is decided when the image is built. Rebuild, or pin it"
		}
		return m[1], "", nil, false, "the file gives a range, not one version. Check that the range allows the fixed version, then rebuild"
	}
	return "", "", nil, false, ""
}

// A dependency line in package.json: "name": "^1.2.3". The operator in
// front of the version is kept.
var npmDep = regexp.MustCompile(`^(\s*")((?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*)("\s*:\s*")([~^]?)(\d[A-Za-z0-9.+-]*)(".*)$`)
var npmAny = regexp.MustCompile(`^\s*"((?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*)"\s*:\s*"([^"]*)"`)

func npmLine(line string) (string, string, func(string) string, bool, string) {
	body, end := strings.TrimRight(line, "\r\n"), line[len(strings.TrimRight(line, "\r\n")):]
	if m := npmDep.FindStringSubmatch(body); m != nil {
		return m[2], m[5], func(to string) string { return m[1] + m[2] + m[3] + m[4] + to + m[6] + end }, true, ""
	}
	if m := npmAny.FindStringSubmatch(body); m != nil {
		return m[1], "", nil, false, "its version is given as " + quote(m[2]) + ", which is not one version or a simple range"
	}
	return "", "", nil, false, ""
}

func quote(s string) string {
	if len(s) > 60 {
		s = s[:60] + "…"
	}
	return `"` + s + `"`
}

var (
	pomDependency = regexp.MustCompile(`(?s)<dependency>.*?</dependency>`)
	pomGroup      = regexp.MustCompile(`<groupId>\s*([^<\s]+)\s*</groupId>`)
	pomArtifact   = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
	pomVersion    = regexp.MustCompile(`(<version>\s*)([^<\s]+)(\s*</version>)`)
	pomProperty   = regexp.MustCompile(`^\$\{([A-Za-z0-9._-]+)\}$`)
)

// editPom changes the version of a dependency that states one. A version
// held in a property is changed in the property, when exactly one
// dependency uses that property; otherwise it is left for a person.
func editPom(contents string, wants []Want) (string, []Applied, []string) {
	byName := map[string]Want{}
	for _, w := range wants {
		if kind(w.Type) == "java" && w.To != "" {
			byName[w.Name] = w
		}
	}
	if len(byName) == 0 {
		return contents, nil, nil
	}
	var applied []Applied
	var notes []string
	lineOf := func(offset int) int { return strings.Count(contents[:offset], "\n") + 1 }

	// Collected first and applied from the end, so earlier offsets hold.
	type change struct {
		start, end int
		text       string
		a          Applied
	}
	var changes []change
	for _, loc := range pomDependency.FindAllStringIndex(contents, -1) {
		block := contents[loc[0]:loc[1]]
		g, a := pomGroup.FindStringSubmatch(block), pomArtifact.FindStringSubmatch(block)
		if g == nil || a == nil {
			continue
		}
		w, wanted := byName[g[1]+":"+a[1]]
		if !wanted {
			continue
		}
		v := pomVersion.FindStringSubmatchIndex(block)
		if v == nil {
			notes = append(notes, fmt.Sprintf("line %d: %s is not changed: this file does not give its version. It comes from a parent or from dependencyManagement, which is where to change it", lineOf(loc[0]), w.Name))
			continue
		}
		version := block[v[4]:v[5]]
		at := loc[0] + v[4]
		if p := pomProperty.FindStringSubmatch(version); p != nil {
			prop := regexp.MustCompile(`(<` + regexp.QuoteMeta(p[1]) + `>\s*)([^<\s]+)(\s*</` + regexp.QuoteMeta(p[1]) + `>)`)
			uses := strings.Count(contents, "${"+p[1]+"}")
			m := prop.FindStringSubmatchIndex(contents)
			if m == nil || uses != 1 {
				notes = append(notes, fmt.Sprintf("line %d: %s is not changed: its version is the property %s, which %s. Change the property by hand", lineOf(loc[0]), w.Name, p[1],
					map[bool]string{true: "is not set in this file", false: "other dependencies use too"}[m == nil]))
				continue
			}
			version, at = contents[m[4]:m[5]], m[4]
		}
		if match.Compare("java", version, w.To) >= 0 {
			continue
		}
		changes = append(changes, change{at, at + len(version), w.To, Applied{Want: w, Line: lineOf(at), Was: version}})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].start > changes[j].start })
	out := contents
	for _, c := range changes {
		out = out[:c.start] + c.text + out[c.end:]
		applied = append(applied, c.a)
	}
	sort.Slice(applied, func(i, j int) bool { return applied[i].Line < applied[j].Line })
	return out, applied, notes
}
