package depfix

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/pkg/match"
)

// The build files beyond the first three: pyproject.toml (the standard
// form and Poetry's), Gradle build files, and go.mod. The rule is the
// same in each: a line that states one version is moved forwards to the
// fixed one and nothing else on it changes; a line that does not is left,
// with the reason.

// wanted indexes the wants of one kind by name.
func wanted(wants []Want, typ string) map[string]Want {
	byName := map[string]Want{}
	for _, w := range wants {
		if kind(w.Type) == typ && w.To != "" {
			byName[normal(typ, w.Name)] = w
		}
	}
	return byName
}

var (
	tomlTable = regexp.MustCompile(`^\[+\s*([A-Za-z0-9_."'-]+)\s*\]+\s*(?:#.*)?$`)
	tomlKey   = regexp.MustCompile(`^([A-Za-z0-9_-]+|"[^"]*")\s*=`)
	// One requirement in quotes, as PEP 508 writes it.
	tomlQuoted = regexp.MustCompile(`"([^"\\]*)"|'([^'\\]*)'`)
	reqPin     = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*\[[A-Za-z0-9._, -]*\])?(\s*==\s*)([A-Za-z0-9][A-Za-z0-9.!+_-]*)(\s*(?:;.*)?)$`)
	reqName    = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([<>=!~@(].*)?(?:;.*)?$`)
	// Poetry: name = "1.2.3", name = "^1.2.3", name = { version = "1.2.3", ... }.
	poetryPin = regexp.MustCompile(`^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*=\s*(?:\{[^}]*?\bversion\s*=\s*)?")(\^|~|==|)(\d[A-Za-z0-9.!+_-]*)(".*)$`)
	poetryAny = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.*)$`)
)

// editPyproject changes pyproject.toml: requirement strings in the
// project's dependency lists, and the dependency tables Poetry keeps.
// Anything else in the file, including a line that happens to name a
// library, is not a dependency and is left alone.
func editPyproject(contents string, wants []Want) (string, []Applied, []string) {
	byName := wanted(wants, "python")
	if len(byName) == 0 {
		return contents, nil, nil
	}
	var applied []Applied
	var notes []string
	lines := strings.SplitAfter(contents, "\n")
	section, inList := "", false
	for i, line := range lines {
		body := strings.TrimRight(line, "\r\n")
		end := line[len(body):]
		trimmed := strings.TrimSpace(body)
		if m := tomlTable.FindStringSubmatch(trimmed); m != nil {
			section, inList = strings.ReplaceAll(m[1], `"`, ""), false
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		poetry := section == "tool.poetry.dependencies" || section == "tool.poetry.dev-dependencies" ||
			strings.HasPrefix(section, "tool.poetry.group.") && strings.HasSuffix(section, ".dependencies")
		if poetry {
			m := poetryAny.FindStringSubmatch(body)
			if m == nil {
				continue
			}
			w, ok := byName[normal("python", m[1])]
			if !ok {
				continue
			}
			p := poetryPin.FindStringSubmatch(body)
			if p == nil {
				notes = append(notes, fmt.Sprintf("line %d: %s is not changed: its version is given as %s, which is not one version or a simple range", i+1, w.Name, quote(strings.Trim(strings.TrimSpace(m[2]), `"'`))))
				continue
			}
			if match.Compare("python", p[5], w.To) >= 0 {
				continue
			}
			lines[i] = p[1] + p[2] + p[3] + p[4] + w.To + p[6] + end
			applied = append(applied, Applied{Want: w, Line: i + 1, Was: p[5]})
			continue
		}

		// The standard form: lists of requirement strings.
		lists := section == "project.optional-dependencies" || section == "dependency-groups"
		at := 0
		if !inList {
			k := tomlKey.FindStringSubmatch(trimmed)
			open := strings.Index(body, "[")
			if k == nil || open < 0 || !(lists || section == "project" && k[1] == "dependencies") {
				continue
			}
			inList, at = true, open+1
		}
		rest := body[at:]
		if c := strings.Index(rest, "#"); c >= 0 && strings.Count(rest[:c], `"`)%2 == 0 && strings.Count(rest[:c], `'`)%2 == 0 {
			rest = rest[:c]
		}
		// Rewritten from the end of the line, so earlier offsets hold.
		found := tomlQuoted.FindAllStringSubmatchIndex(rest, -1)
		for j := len(found) - 1; j >= 0; j-- {
			q := found[j]
			from, to := q[2], q[3]
			if from < 0 {
				from, to = q[4], q[5]
			}
			req := rest[from:to]
			name := reqName.FindStringSubmatch(req)
			if name == nil {
				continue
			}
			w, ok := byName[normal("python", name[1])]
			if !ok {
				continue
			}
			p := reqPin.FindStringSubmatch(req)
			switch {
			case p == nil && name[2] == "":
				notes = append(notes, fmt.Sprintf("line %d: %s is not changed: the file does not hold it to a version, so the version installed is decided when the image is built. Rebuild, or pin it", i+1, w.Name))
			case p == nil:
				notes = append(notes, fmt.Sprintf("line %d: %s is not changed: the file gives a range, not one version. Check that the range allows the fixed version, then rebuild", i+1, w.Name))
			case match.Compare("python", p[5], w.To) < 0:
				body = body[:at+from] + p[1] + p[2] + p[3] + p[4] + w.To + p[6] + body[at+to:]
				applied = append(applied, Applied{Want: w, Line: i + 1, Was: p[5]})
			}
		}
		lines[i] = body + end
		// The list ends at a bracket that is not inside a requirement,
		// where one closes a list of extras.
		if strings.Contains(tomlQuoted.ReplaceAllString(rest, ""), "]") {
			inList = false
		}
	}
	return strings.Join(lines, ""), applied, notes
}

var (
	// 'group:artifact:version' in either kind of quote, with an optional
	// classifier or @type after the version.
	gradleCoord = regexp.MustCompile(`(['"])([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([^'":@\s]+)((?::[A-Za-z0-9_.-]+)?(?:@[A-Za-z0-9]+)?)(['"])`)
	// group: 'g', name: 'a', version: 'v'
	gradleMap = regexp.MustCompile(`(group\s*[:=]\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*name\s*[:=]\s*['"]([A-Za-z0-9_.-]+)['"]\s*,\s*version\s*[:=]\s*['"])([^'"]+)(['"])`)
)

// editGradle changes a dependency written out with its version in a
// Gradle build file. A version held in a variable or a version catalog is
// left for a person: it is set somewhere this file does not show.
func editGradle(contents string, wants []Want) (string, []Applied, []string) {
	byName := wanted(wants, "java")
	if len(byName) == 0 {
		return contents, nil, nil
	}
	var applied []Applied
	var notes []string
	lines := strings.SplitAfter(contents, "\n")
	for i, line := range lines {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") {
			continue
		}
		type spot struct {
			name       string
			start, end int
		}
		var spots []spot
		for _, m := range gradleCoord.FindAllStringSubmatchIndex(line, -1) {
			spots = append(spots, spot{line[m[4]:m[5]] + ":" + line[m[6]:m[7]], m[8], m[9]})
		}
		for _, m := range gradleMap.FindAllStringSubmatchIndex(line, -1) {
			spots = append(spots, spot{line[m[4]:m[5]] + ":" + line[m[6]:m[7]], m[8], m[9]})
		}
		// Rewritten from the end of the line, so earlier offsets hold.
		for j := len(spots) - 1; j >= 0; j-- {
			s := spots[j]
			w, ok := byName[s.name]
			if !ok {
				continue
			}
			version := line[s.start:s.end]
			if strings.ContainsAny(version, "${}+[(,") {
				notes = append(notes, fmt.Sprintf("line %d: %s is not changed: its version is given as %s, which is set somewhere else or is a range. Change it there", i+1, w.Name, quote(version)))
				continue
			}
			if match.Compare("java", version, w.To) >= 0 {
				continue
			}
			line = line[:s.start] + w.To + line[s.end:]
			applied = append(applied, Applied{Want: w, Line: i + 1, Was: version})
		}
		lines[i] = line
	}
	return strings.Join(lines, ""), applied, notes
}

// A requirement in go.mod: the module, then its version.
var goRequire = regexp.MustCompile(`^(\s*(?:require\s+)?)([A-Za-z0-9][A-Za-z0-9._~/-]*\.[A-Za-z0-9._~/-]+)(\s+v)(\d[A-Za-z0-9.+-]*)(.*?)(\r?\n?)$`)

// goMajor is the major version a Go module's path belongs to: 2 for a
// path ending /v2, and so on; 0 and 1 share a path.
func goMajor(version string) string {
	major, _, _ := strings.Cut(version, ".")
	if major == "0" {
		return "1"
	}
	return major
}

// editGoMod changes the version a go.mod requires. go.sum is not changed:
// its lines are checksums, which come from running go.
func editGoMod(contents string, wants []Want) (string, []Applied, []string) {
	byName := wanted(wants, "golang")
	if len(byName) == 0 {
		return contents, nil, nil
	}
	var applied []Applied
	var notes []string
	lines := strings.SplitAfter(contents, "\n")
	block := ""
	for i, line := range lines {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasSuffix(t, "(") && block == "":
			block = strings.TrimSpace(strings.TrimSuffix(t, "("))
			continue
		case t == ")":
			block = ""
			continue
		case t == "" || strings.HasPrefix(t, "//"):
			continue
		}
		if block == "replace" || strings.HasPrefix(t, "replace ") {
			// A replaced module is built from somewhere else.
			name := strings.Fields(strings.TrimPrefix(t, "replace "))
			if len(name) > 0 {
				if w, ok := byName[name[0]]; ok {
					notes = append(notes, fmt.Sprintf("line %d: %s is not changed: the file replaces it with something else, which is where the fix has to come from", i+1, w.Name))
				}
			}
			continue
		}
		if block != "require" && !(block == "" && strings.HasPrefix(t, "require ")) {
			continue
		}
		m := goRequire.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		w, ok := byName[m[2]]
		if !ok {
			continue
		}
		to := strings.TrimPrefix(w.To, "v")
		if match.Compare("golang", m[4], to) >= 0 {
			continue
		}
		if goMajor(m[4]) != goMajor(to) {
			notes = append(notes, fmt.Sprintf("line %d: %s is not changed: the fix is in v%s, and in Go a new major version is a different module. Change the imports to it by hand", i+1, w.Name, goMajor(to)))
			continue
		}
		lines[i] = m[1] + m[2] + m[3] + to + m[5] + m[6]
		applied = append(applied, Applied{Want: w, Line: i + 1, Was: m[4]})
	}
	return strings.Join(lines, ""), applied, notes
}
