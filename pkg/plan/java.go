package plan

import (
	"bytes"
	"errors"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// JavaPlan is a proposal against authenticated sources. It records the
// expected lock delta, never a hand-written substitute for a resolver lock.
type JavaPlan struct {
	MavenModules     map[string][2]string `json:"maven_modules,omitempty"`
	DeclarationOrder []string             `json:"declaration_order,omitempty"`
	ResolverReady    bool                 `json:"resolver_input_supported"`
	Tool             string               `json:"tool"`
	Inputs           []SourceInput        `json:"inputs"`
	Files            []ChangeSet          `json:"files"`
	Direct           map[string][2]string `json:"direct"`
	Managed          map[string][2]string `json:"managed"`
	Locked           map[string][2]string `json:"locked"`
	Checks           []string             `json:"checks"`
}

var (
	errJavaSource     = errors.New("Use an exact, bounded Java dependency project with its local management files")
	errJavaConflict   = errors.New("Java pins, managed versions or lock records disagree with the requested change")
	errJavaResolution = errors.New("The resolver did not reproduce the reviewed Java dependency graph")
	javaFileName      = regexp.MustCompile(`^(gradle/libs[.]versions[.]toml|([a-zA-Z0-9][a-zA-Z0-9._-]*/)*(pom[.]xml|build[.]gradle([.]kts)?|gradle[.]lockfile))$`)
	gradleBlock       = regexp.MustCompile(`^\s*(?:plugins\s*\{\s*(?:java|` + "`java-library`" + `|id\s*(?:'java(?:-library)?'|"java(?:-library)?"|\("java(?:-library)?"\)))\s*\}\s*)?(?:repositories\s*\{\s*mavenCentral\(\)\s*\}\s*)?(?:dependencyLocking\s*\{\s*lockAllConfigurations\(\)\s*\}\s*)?dependencies\s*\{([^{}]+)\}\s*$`)
	gradlePin         = regexp.MustCompile(`^\s*(implementation|api|runtimeOnly|compileOnly)\s*(?:'([^']+)'|"([^"]+)"|\("([^"]+)"\))\s*$`)
	gradleConfigs     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*(,[a-zA-Z][a-zA-Z0-9_-]*)*$`)
)

type javaProject struct {
	*JavaPlan
	data      map[string][]byte
	targets   map[string][2]string
	edits     map[string][]Edit
	pins      map[string][2]string
	locations map[string]map[int][2]string
}

// CoordinateJava accepts reviewed relative labels, never opens them and
// never executes submitted build scripts. Callers must verify source grants
// and supported targets. A proposal is conditional on native resolution.
func CoordinateJava(inputs map[string][]byte, targets map[string][2]string) (*JavaPlan, map[string][]byte, error) {
	if len(inputs) == 0 || len(inputs) > 16 || len(targets) == 0 || len(targets) > 256 {
		return nil, nil, errJavaSource
	}
	p := javaProject{
		JavaPlan: &JavaPlan{Direct: make(map[string][2]string), Managed: make(map[string][2]string), Locked: make(map[string][2]string)},
		data:     inputs, targets: targets, edits: map[string][]Edit{}, pins: map[string][2]string{}, locations: map[string]map[int][2]string{},
	}
	for name, pair := range targets {
		if !validPair("maven", name, pair[0], pair[1]) {
			return nil, nil, errJavaConflict
		}
	}
	for _, key := range slices.Sorted(maps.Keys(inputs)) {
		data := inputs[key]
		if len(key) > 200 || !javaFileName.MatchString(key) || len(data) > 128<<10 {
			return nil, nil, errJavaSource
		}
		source := SourceInput{key, fingerprint(data)}
		if !source.Matches(data) {
			return nil, nil, errJavaSource
		}
		p.Inputs = append(p.Inputs, source)
	}
	if inputs["pom.xml"] != nil {
		p.Tool = "Maven"
		p.ResolverReady = len(inputs) == 1
		if err := p.maven(); err != nil {
			return nil, nil, err
		}
		if len(p.Direct) == 0 {
			p.ResolverReady = false
		}
		p.Checks = []string{"Resolve both reactor versions offline and compare Maven dependency trees, including inherited and transitive versions."}
	} else {
		p.Tool = "Gradle"
		if err := p.gradle(); err != nil {
			return nil, nil, err
		}
		p.Checks = []string{"Regenerate dependency locks offline in an isolated copy. Compare every resolved configuration against the reviewed change."}
	}
	for name := range targets {
		if p.Direct[name][0] == "" && p.Managed[name][0] == "" && p.Locked[name][0] == "" {
			return nil, nil, errJavaConflict
		}
	}
	p.Checks = append(p.Checks, "Verify approved artifact hashes, rebuild in isolation, run application tests and reassess the candidate. Restore the original digest and locks on failure.")
	result := map[string][]byte{}
	for _, input := range p.Inputs {
		src := inputs[input.Name]
		if edits := p.edits[input.Name]; len(edits) != 0 {
			change := input.Combine(src, edits)
			if change == nil {
				return nil, nil, errJavaConflict
			}
			var buf bytes.Buffer
			start := 0
			for _, edit := range change.Edits {
				buf.Write(src[start:edit.Offset])
				buf.WriteString(edit.After)
				start = edit.Offset + len(edit.Before)
			}
			buf.Write(src[start:])
			src = buf.Bytes()
			if fingerprint(src) != change.Candidate {
				return nil, nil, errJavaConflict
			}
			p.Files = append(p.Files, *change)
		}
		result[input.Name] = bytes.Clone(src)
	}
	if len(p.Files) == 0 || len(p.GradleTransitive()) > 0 && !p.GradleImportReady(inputs) {
		return nil, nil, errJavaConflict
	}
	return p.JavaPlan, result, nil
}

func javaCoordinate(name string) bool {
	return len(name) <= 214 && javaName.MatchString(name) && !strings.Contains(name, "..") && !strings.Contains(name, ".:") && !strings.HasSuffix(name, ".")
}

func (p *javaProject) pin(src SourceInput, name, version string, pos int, role map[string][2]string) error {
	if !javaCoordinate(name) || !numericRelease.MatchString(version) {
		return errJavaSource
	}
	pair, changed := p.targets[name]
	if !changed {
		pair = [2]string{version, version}
	}
	if existing, ok := p.pins[name]; ok && pair != existing || version != pair[0] {
		return errJavaConflict
	}
	p.pins[name], role[name] = pair, pair
	if len(p.pins) > 256 {
		return errJavaSource
	}
	if pos >= 0 {
		if p.locations[src.Name] == nil {
			p.locations[src.Name] = make(map[int][2]string)
		}
		// Shared Maven properties must move every consumer in lockstep.
		if old, ok := p.locations[src.Name][pos]; ok {
			if old != pair {
				return errJavaConflict
			}
			return nil
		}
		p.locations[src.Name][pos] = pair
	}
	if changed && pos >= 0 {
		e := src.edit(p.data[src.Name], pos, version, pair[1])
		if e == nil {
			return errJavaConflict
		}
		p.edits[src.Name] = append(p.edits[src.Name], *e)
	}
	return nil
}

func (p *javaProject) gradle() error {
	catalog, err := p.gradleCatalog()
	if err != nil {
		return err
	}
	used := map[string]bool{}
	for _, src := range p.Inputs {
		label := src.Name
		if label == gradleCatalogName {
			continue
		}
		base := path.Base(label)
		dir := path.Dir(label)
		groovy := p.data[path.Join(dir, "build.gradle")] != nil
		kotlin := p.data[path.Join(dir, "build.gradle.kts")] != nil
		if groovy == kotlin || base == "pom.xml" {
			return errJavaSource
		}
		if base == "gradle.lockfile" {
			continue
		}
		doc := p.data[label]
		block := gradleBlock.FindSubmatchIndex(doc)
		if block == nil {
			return errJavaSource
		}
		seen := map[string]bool{}
		pos := block[2]
		for raw := range strings.SplitAfterSeq(string(doc[pos:block[3]]), "\n") {
			line := strings.TrimSpace(raw)
			if line != "" {
				dependency := gradleReference.FindStringSubmatch(line)
				var ref gradleLibrary
				if dependency != nil {
					alias := dependency[1]
					ref = catalog[alias]
					if ref.name == "" {
						return errJavaSource
					}
					used[alias] = true
				} else {
					g := gradlePin.FindStringSubmatch(line)
					if g == nil || kotlin && g[4] == "" || g[4] == "" && !strings.ContainsAny(line[len(g[1]):len(g[1])+1], " \t") {
						return errJavaSource
					}
					coord := g[2] + g[3] + g[4]
					idx := strings.LastIndexByte(coord, ':')
					if idx < 0 {
						return errJavaConflict
					}
					ref = gradleLibrary{src, coord[:idx], coord[idx+1:], pos + strings.Index(raw, coord) + idx + 1}
				}
				if len(seen) >= 256 || seen[ref.name] {
					return errJavaConflict
				}
				seen[ref.name] = true
				if err := p.pin(ref.src, ref.name, ref.version, ref.pos, p.Direct); err != nil {
					return err
				}
			}
			pos += len(raw)
		}
		if len(seen) == 0 {
			return errJavaSource
		}
		if lock, ok := p.data[path.Join(dir, "gradle.lockfile")]; ok {
			entries, err := gradleGraph(lock)
			if err != nil {
				return err
			}
			for name, entry := range entries {
				if name == "empty" {
					continue
				}
				if err := p.pin(src, name, entry[0], -1, p.Locked); err != nil {
					return err
				}
				delete(seen, name)
			}
			if len(seen) > 0 {
				return errJavaConflict
			}
		}
	}
	if len(used) != len(catalog) {
		return errJavaConflict
	}
	return nil
}

func gradleGraph(data []byte) (map[string][2]string, error) {
	out := map[string][2]string{}

	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		spec, configs, ok := strings.Cut(line, "=")
		if !ok || !gradleConfigs.MatchString(configs) && !(spec == "empty" && configs == "") {
			return nil, errJavaSource
		}
		if spec == "empty" && out[spec][0] == "" {
			out[spec] = [2]string{"empty", configs}
			continue
		}
		idx := strings.LastIndexByte(spec, ':')
		if idx <= 0 || idx > 214 || !javaCoordinate(spec[:idx]) || !numericRelease.MatchString(spec[idx+1:]) || out[spec[:idx]][0] != "" || len(out) >= 256 {
			return nil, errJavaSource
		}
		out[spec[:idx]] = [2]string{spec[idx+1:], configs}
	}
	return out, nil
}
