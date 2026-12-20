package plan

import (
	"regexp"
	"strings"
)

const gradleCatalogName = "gradle/libs.versions.toml"

var (
	gradleReference = regexp.MustCompile(`^(?:api|implementation|compileOnly|runtimeOnly)\(libs\.([a-z][A-Za-z0-9.]+)\)$`)
	catalogVersion  = regexp.MustCompile(`^([a-z][A-Za-z0-9_-]{1,63})\s*=\s*"([0-9.]+)"$`)
	catalogLibrary  = regexp.MustCompile(`^([a-z][A-Za-z0-9_-]{1,63})\s*=\s*\{\s*module\s*=\s*"([^"]+)"\s*,\s*version\.ref\s*=\s*"([a-z][A-Za-z0-9_-]{1,63})"\s*\}$`)
)

type gradleLibrary struct {
	src           SourceInput
	name, version string
	pos           int
}

// Only accept a fully consumed literal version catalog. An unused alias could
// change an omitted module via the same version ref. Leave such inputs on hold.
func (p *javaProject) gradleCatalog() (map[string]gradleLibrary, error) {
	data, exists := p.data[gradleCatalogName]
	if !exists {
		return nil, nil
	}
	input := SourceInput{gradleCatalogName, fingerprint(data)}
	versions := map[string]gradleLibrary{}
	libs := map[string]gradleLibrary{}
	stage, pos := 0, 0
	normalize := strings.NewReplacer("-", ".", "_", ".")
	aliases := map[string]bool{}
	for raw := range strings.SplitAfterSeq(string(data), "\n") {
		start := pos
		pos += len(raw)
		line := strings.TrimSpace(raw)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case stage == 0 && line == "[versions]":
			stage = 1
		case stage == 1 && line == "[libraries]":
			stage = 2
		case stage == 1:
			v := catalogVersion.FindStringSubmatch(line)
			if v == nil || !numericRelease.MatchString(v[2]) || aliases[normalize.Replace(v[1])] || len(versions) >= 256 {
				return nil, errJavaSource
			}
			aliases[normalize.Replace(v[1])] = true
			versions[v[1]] = gradleLibrary{input, "", v[2], start + strings.LastIndex(raw, v[2])}
		case stage == 2:
			item := catalogLibrary.FindStringSubmatch(line)
			if item == nil || !javaCoordinate(item[2]) || len(libs) >= 256 {
				return nil, errJavaSource
			}
			alias := normalize.Replace(item[1])
			prefix, _, _ := strings.Cut(alias, ".")
			switch prefix {
			case "bundles", "plugins", "versions", "extensions", "class", "convention":
				return nil, errJavaSource
			}
			ref := versions[item[3]]
			if ref.version == "" || libs[alias].name != "" || strings.Contains(alias, "..") || strings.HasSuffix(alias, ".") {
				return nil, errJavaConflict
			}
			ref.name = item[2]
			libs[alias] = ref
		default:
			return nil, errJavaSource
		}
	}
	if len(libs) == 0 {
		return nil, errJavaSource
	}
	return libs, nil
}
