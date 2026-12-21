package plan

import (
	"bytes"
	"errors"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/pkg/match"
)

// PEP621Plan reviews static direct dependencies against a complete hash lock.
// Only the offline solver can establish graph membership and compatibility.
type PEP621Plan struct {
	Files      []ChangeSet          `json:"files"`
	Inputs     map[string]string    `json:"inputs"`
	Transitive map[string][2]string `json:"transitive"`
	Compared   int                  `json:"compared_packages"`
}

var (
	pepName    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	pepRelease = regexp.MustCompile(`^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){1,2}$`)
	pepUpper   = regexp.MustCompile(`^(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){0,2}$`)
	pepHash    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	pepKey     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	pepHeader  = regexp.MustCompile(`^\[(project|project[.]urls|project[.]scripts|build-system)\]$`)
	pepValue   = regexp.MustCompile(`^("[^"\\\x00-\x1f\x7f]*"|'[^'\\\x00-\x1f\x7f]*')`)
)

type pepPin struct {
	version string // exact version or inclusive lower bound
	upper   string // exclusive, empty for exact pins
	offset  int
	literal string
}

// Parse a narrow numeric subset. Keep the upper bound outside the edit so a
// repair can tighten an interval but can never relax a compatibility limit.
func pepRequirement(text string, start int) (string, pepPin, bool) {
	name, version, exact := strings.Cut(text, "==")
	var upper string
	if !exact {
		var ok bool
		name, version, ok = strings.Cut(text, ">=")
		if !ok {
			return "", pepPin{}, false
		}
		version, upper, ok = strings.Cut(version, ",<")
		if !ok || !pepUpper.MatchString(upper) {
			return "", pepPin{}, false
		}
	}
	return name, pepPin{version: version, upper: upper, offset: start + len(name) + 2},
		len(name) <= 96 && pepRelease.MatchString(version)
}

func (pin pepPin) allows(locked, target string) bool {
	if pin.upper == "" {
		return locked == pin.version
	}
	return locked != "" && match.Compare("pypi", locked, pin.version) >= 0 &&
		match.Compare("pypi", locked, pin.upper) < 0 &&
		(target == "" || match.Compare("pypi", target, pin.upper) < 0)
}

// Parse only an unambiguous TOML subset for preview. Full TOML parsing and
// semantic comparison of both documents are mandatory in the Python worker.
func pepDirect(data []byte) map[string]pepPin {
	out := map[string]pepPin{}
	seen := map[string]bool{}
	section, array := "", ""
	nextValue := false
	cursor := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		start := cursor
		cursor += len(line) + 1
		rest := strings.TrimLeft(line, " \t")
		if rest == "" || rest[0] == '#' {
			continue
		}
		if array == "" {
			if rest[0] == '[' {
				head, _, _ := strings.Cut(rest, "#")
				head = strings.TrimRight(head, " \t")
				if !pepHeader.MatchString(head) || seen[head] {
					return nil
				}
				seen[head] = true
				section = head
				continue
			}
			key, value, ok := strings.Cut(rest, "=")
			key = strings.TrimRight(key, " \t")
			full := section + key
			if section == "" || !ok || !pepKey.MatchString(key) || seen[full] || section == "[project]" && (key == "dynamic" || key == "optional-dependencies") {
				return nil
			}
			seen[full] = true
			rest = strings.TrimLeft(value, " \t")
			if strings.HasPrefix(rest, "[") {
				if full == "[project]name" || full == "[project]version" || full == "[project]requires-python" {
					return nil
				}
				array, nextValue = full, true
				rest = strings.TrimLeft(rest[1:], " \t")
			} else {
				literal := pepValue.FindString(rest)
				if literal == "" || full == "[project]dependencies" {
					return nil
				}
				text := literal[1 : len(literal)-1]
				if full == "[project]name" && !projectName.MatchString(text) || full == "[project]version" && text == "" {
					return nil
				}
				rest = strings.TrimLeft(rest[len(literal):], " \t")
				if rest != "" && rest[0] != '#' {
					return nil
				}
				continue
			}
		}
		for rest != "" && rest[0] != '#' {
			if rest[0] == ']' {
				array = ""
				rest = strings.TrimLeft(rest[1:], " \t")
				if rest != "" && rest[0] != '#' {
					return nil
				}
				break
			}
			if !nextValue {
				if rest[0] != ',' {
					return nil
				}
				nextValue = true
				rest = strings.TrimLeft(rest[1:], " \t")
				continue
			}
			literal := pepValue.FindString(rest)
			if literal == "" {
				return nil
			}
			if array == "[project]dependencies" {
				text := literal[1 : len(literal)-1]
				name, pin, ok := pepRequirement(text, start+len(line)-len(rest)+1)
				key := PythonName(name)
				if !ok || !projectName.MatchString(name) || out[key].version != "" || len(out) >= 64 {
					return nil
				}
				pin.literal = text
				out[key] = pin
			}
			nextValue = false
			rest = strings.TrimLeft(rest[len(literal):], " \t")
		}
	}
	if array != "" || !seen["[project]name"] || !seen["[project]version"] || len(out) == 0 {
		return nil
	}
	return out
}

// directRows preserves user order, spacing and plain ASCII comments. Only
// normalized pins enter the solver. Never pass the source file to pip.
func directRows(data []byte) map[string]pepPin {
	if len(data) == 0 || len(data) > 8192 || data[len(data)-1] != '\n' {
		return nil
	}
	out := map[string]pepPin{}
	offset := 0
	for line := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		base := offset
		offset += len(line) + 1
		for _, c := range line {
			if c != '\t' && (c < 32 || c > 126 || c == '\\' || c == '$') {
				return nil
			}
		}
		body, _, comment := strings.Cut(line, "#")
		if comment && len(body) > 0 && !strings.HasSuffix(body, " ") && !strings.HasSuffix(body, "\t") {
			return nil
		}
		body = strings.TrimSpace(body)
		if body == "" {
			continue
		}
		name, pin, ok := pepRequirement(body, base+strings.Index(line, body))
		if !ok || !pepName.MatchString(name) || out[name].version != "" || len(out) >= 64 {
			return nil
		}
		out[name] = pin
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func pepRows(data []byte, locked bool) map[string]pepPin {
	if len(data) == 0 || len(data) > 8192 || data[len(data)-1] != '\n' {
		return nil
	}
	pins := map[string]pepPin{}
	offset, previous := 0, ""
	for row := range strings.SplitSeq(string(data[:len(data)-1]), "\n") {
		pin := row
		if locked {
			var digest string
			var ok bool
			pin, digest, ok = strings.Cut(row, " --hash=sha256:")
			if !ok || !pepHash.MatchString(digest) {
				return nil
			}
		}
		name, parsed, ok := pepRequirement(pin, offset)
		if !ok || locked && parsed.upper != "" || !pepName.MatchString(name) || name <= previous || len(pins) >= 64 {
			return nil
		}
		pins[name] = parsed
		previous = name
		offset += len(row) + 1
	}
	return pins
}

// CoordinatePEP621 takes authenticated bytes and returns source edits only.
// A lock cannot be patched in place because every changed wheel needs a new
// independently approved digest. The old lock is always an immutable input.
func CoordinatePEP621(sources map[string][]byte, targets map[string][2]string) (*PEP621Plan, map[string][]byte, error) {
	return coordinateLocked(sources, targets, "pyproject.toml", "requirements.lock")
}

// CoordinateLockedPython preserves a customer's requirements filenames while
// treating the hash lock as immutable evidence for the native two-graph solve.
func CoordinateLockedPython(sources map[string][]byte, targets map[string][2]string) (*PEP621Plan, map[string][]byte, error) {
	if _, ok := sources["pyproject.toml"]; ok {
		return CoordinatePEP621(sources, targets)
	}
	lock := "requirements.txt"
	if _, ok := sources["requirements.lock"]; ok {
		lock = "requirements.lock"
	}
	return coordinateLocked(sources, targets, "requirements.in", lock)
}

func coordinateLocked(sources map[string][]byte, targets map[string][2]string, manifest, lock string) (*PEP621Plan, map[string][]byte, error) {
	bad := errors.New("direct dependencies, constraints and the canonical hash lock must agree")
	if len(sources) < 2 || len(sources) > 3 || len(targets) == 0 || len(targets) > 64 {
		return nil, nil, bad
	}
	p := &PEP621Plan{Inputs: map[string]string{}, Transitive: map[string][2]string{}}
	for name, data := range sources {
		if name != manifest && name != lock && name != "constraints.txt" || len(data) > 128<<10 {
			return nil, nil, bad
		}
		input := SourceInput{name, fingerprint(data)}
		if !input.Matches(data) {
			return nil, nil, bad
		}
		p.Inputs[name] = input.SHA256
	}
	direct := pepDirect(sources["pyproject.toml"])
	if manifest == "requirements.in" {
		direct = directRows(sources[manifest])
	}
	locked := pepRows(sources[lock], true)
	if direct == nil || locked == nil {
		return nil, nil, bad
	}
	p.Compared = len(locked)
	for name, pair := range targets {
		if locked[name].version != pair[0] || !validPair("pypi", name, pair[0], pair[1]) {
			return nil, nil, bad
		}
		if direct[name].version == "" {
			p.Transitive[name] = pair
		}
	}
	result := map[string][]byte{}
	for _, name := range []string{manifest, "constraints.txt"} {
		data, exists := sources[name]
		if !exists {
			continue
		}
		pins := direct
		if name == "constraints.txt" {
			pins = pepRows(data, false)
			if pins == nil {
				return nil, nil, bad
			}
		}
		input := SourceInput{name, p.Inputs[name]}
		var edits []Edit
		for key, pin := range pins {
			if !pin.allows(locked[key].version, targets[key][1]) {
				return nil, nil, bad
			}
			if pair, ok := targets[key]; ok {
				// The offline TOML worker must also identify the changed
				// literal uniquely, including text in comments or metadata.
				if pin.literal != "" && bytes.Count(data, []byte(pin.literal)) != 1 {
					return nil, nil, bad
				}
				change := input.edit(data, pin.offset, pin.version, pair[1])
				if change == nil {
					return nil, nil, bad
				}
				edits = append(edits, *change)
			}
		}
		if len(edits) == 0 {
			result[name] = bytes.Clone(data)
			continue
		}
		change := input.Combine(data, edits)
		if change == nil {
			return nil, nil, bad
		}
		var updated bytes.Buffer
		cursor := 0
		for _, edit := range change.Edits {
			updated.Write(data[cursor:edit.Offset])
			updated.WriteString(edit.After)
			cursor = edit.Offset + len(edit.Before)
		}
		updated.Write(data[cursor:])
		if fingerprint(updated.Bytes()) != change.Candidate || name != "pyproject.toml" && updated.Len() > 8192 {
			return nil, nil, bad
		}
		p.Files = append(p.Files, *change)
		result[name] = updated.Bytes()
	}
	return p, result, nil
}
