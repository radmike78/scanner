package plan

import (
	"bytes"
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// PythonPlan coordinates reviewed, exact direct pins. Only pip in the worker
// may establish compatibility or resolve the remaining dependency graph.
type PythonPlan struct {
	Files  []ChangeSet          `json:"files"`
	Direct map[string][2]string `json:"direct"`
}

var projectName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// CoordinatePython replays each preview against its original bytes. Never
// interpret paths, includes, indexes, URLs, markers or arbitrary options.
func CoordinatePython(inputs map[string][]byte, changes []ChangeSet) (*PythonPlan, map[string][]byte) {
	if len(changes) == 0 || len(changes) > 2 {
		return nil, nil
	}
	p := &PythonPlan{Files: slices.Clone(changes), Direct: map[string][2]string{}}
	slices.SortFunc(p.Files, func(a, b ChangeSet) int { return cmp.Compare(a.Name, b.Name) })
	output := map[string][]byte{}
	for _, c := range p.Files {
		if c.Name != "requirements.in" && c.Name != "requirements.txt" || output[c.Name] != nil {
			return nil, nil
		}
		data := inputs[c.SHA256]
		replay := c.SourceInput.Combine(data, c.Edits)
		if replay == nil || replay.Candidate != c.Candidate || !slices.Equal(replay.Edits, c.Edits) {
			return nil, nil
		}
		var b bytes.Buffer
		edited := 0
		for start, line := 0, ""; start < len(data); start += len(line) {
			rest := data[start:]
			end := bytes.IndexByte(rest, 10) + 1
			if end == 0 {
				end = len(rest)
			}
			line = string(rest[:end])
			if strings.HasPrefix(line, "#") || line == "\n" {
				if strings.ContainsAny(line, "\\\r") {
					return nil, nil
				}
				b.WriteString(line)
				continue
			}
			name, old, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "==")
			if !ok || len(name) > 128 || !projectName.MatchString(name) || !numericRelease.MatchString(old) {
				return nil, nil
			}
			key := strings.ToLower(pythonSeparator.ReplaceAllString(name, "-"))
			next := old
			if edited < len(c.Edits) && c.Edits[edited].Offset == start+len(name)+2 {
				e := c.Edits[edited]
				if e.Before != old || !validPair("pypi", name, old, e.After) {
					return nil, nil
				}
				next = e.After
				edited++
			}
			pair := [2]string{old, next}
			if existing, ok := p.Direct[key]; ok && existing != pair {
				return nil, nil
			}
			p.Direct[key] = pair
			if len(p.Direct) > 256 {
				return nil, nil
			}
			b.WriteString(name + "==" + next + strings.TrimPrefix(line, name+"=="+old))
		}
		if edited != len(c.Edits) || fingerprint(b.Bytes()) != c.Candidate {
			return nil, nil
		}
		output[c.Name] = b.Bytes()
	}
	return p, output
}
