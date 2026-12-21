package plan

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// JavaResolution records the comparison of two offline lock inventories.
// It cannot establish successful application tests or vulnerability closure.
type JavaResolution struct {
	Before     string               `json:"before_sha256"`
	After      string               `json:"after_sha256"`
	Transitive map[string][2]string `json:"transitive"`
}

// MavenRequest projects the supported single-module compile graph onto
// Apache Maven Resolver's inputs. Reactor precedence, scopes and classifiers
// must never be approximated by flattening them into one resolver request.
func (p *JavaPlan) MavenRequest(candidate bool) ([]byte, error) {
	if p == nil || !p.ResolverReady || p.Tool != "Maven" || len(p.Inputs) != 1 || len(p.Direct) == 0 || len(p.Direct) > 256 || len(p.Managed) > 256 {
		return nil, errJavaResolution
	}
	idx := 0
	if candidate {
		idx = 1
	}
	var b bytes.Buffer
	for _, layer := range []struct {
		kind string
		pins map[string][2]string
	}{{"D", p.Direct}, {"M", p.Managed}} {
		keys := slices.Sorted(maps.Keys(layer.pins))
		// Maven resolves equal-depth ties by first declaration.
		if layer.kind == "D" {
			ordered := slices.Clone(p.DeclarationOrder)
			slices.Sort(ordered)
			if !slices.Equal(keys, ordered) {
				return nil, errJavaResolution
			}
			keys = p.DeclarationOrder
		}
		for _, name := range keys {
			ver := layer.pins[name][idx]
			if !javaCoordinate(name) || !numericRelease.MatchString(ver) {
				return nil, errJavaResolution
			}
			b.WriteString(layer.kind + " " + name + ":" + ver + "\n")
		}
	}
	return b.Bytes(), nil
}

var mavenDigest = regexp.MustCompile("^[a-f0-9]{64}$")

func mavenInventory(raw []byte, approved map[string][2]string) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > 128<<10 || raw[len(raw)-1] != '\n' {
		return nil, errJavaResolution
	}
	inventory := map[string]string{}
	for line := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n") {
		gav, rest, ok := strings.Cut(line, " ")
		pom, jar, _ := strings.Cut(rest, " ")
		i := strings.LastIndexByte(gav, ':')
		if !ok || i <= 0 || !javaCoordinate(gav[:i]) || !numericRelease.MatchString(gav[i+1:]) || !mavenDigest.MatchString(pom) || !mavenDigest.MatchString(jar) || approved[gav] != [2]string{pom, jar} || inventory[gav[:i]] != "" || len(inventory) >= 256 {
			return nil, errJavaResolution
		}
		inventory[gav[:i]] = gav[i+1:]
	}
	return inventory, nil
}

// CompareMavenLocks requires an independently authorized map from exact
// group:artifact:version to the POM and JAR SHA-256 in that order. Admit
// only reviewed changes. Even a new transitive requires a separate review.
func (p *JavaPlan) CompareMavenLocks(before, after []byte, approved map[string][2]string) (*JavaResolution, error) {
	if _, err := p.MavenRequest(false); err != nil {
		return nil, err
	}
	a, err := mavenInventory(before, approved)
	if err != nil {
		return nil, err
	}
	b, err := mavenInventory(after, approved)
	if err != nil || len(a) != len(b) {
		return nil, errJavaResolution
	}
	result := &JavaResolution{fingerprint(before), fingerprint(after), map[string][2]string{}}
	for _, pins := range []map[string][2]string{p.Direct, p.Managed} {
		for name, pair := range pins {
			if a[name] == "" && p.Direct[name][0] == "" && pair[0] == pair[1] {
				continue
			}
			if pair != [2]string{a[name], b[name]} {
				return nil, errJavaResolution
			}
		}
	}
	for name, old := range a {
		if b[name] == "" || old != b[name] && p.Direct[name][0] == "" && p.Managed[name][0] == "" {
			return nil, errJavaResolution
		}
		if p.Direct[name][0] == "" {
			result.Transitive[name] = [2]string{old, b[name]}
		}
	}
	return result, nil
}

// CompareGradleLocks consumes only the original and regenerated lock files
// from a separately authorized native Gradle run. Require every module and
// reject changes to the set of resolved configurations or unreviewed pins.
func (p *JavaPlan) CompareGradleLocks(before, after map[string][]byte) error {
	if p == nil || p.Tool != "Gradle" || len(before) == 0 || len(before) != len(after) {
		return errJavaResolution
	}
	count, modules := 0, 0
	for _, src := range p.Inputs {
		if src.Name == gradleCatalogName {
			continue
		}
		if path.Base(src.Name) != "gradle.lockfile" {
			modules++
			continue
		}
		count++
		old, next := before[src.Name], after[src.Name]
		if !src.Matches(old) || len(next) == 0 || len(next) > 128<<10 {
			return errJavaResolution
		}
		a, err := gradleGraph(old)
		if err != nil {
			return errJavaResolution
		}
		b, err := gradleGraph(next)
		if err != nil || len(a) != len(b) {
			return errJavaResolution
		}
		for name, row := range a {
			if name == "empty" && b[name] == row {
				continue
			}
			if b[name][1] != row[1] || p.Locked[name] != [2]string{row[0], b[name][0]} {
				return errJavaResolution
			}
		}
	}
	if count != modules || count != len(before) {
		return errJavaResolution
	}
	return nil
}

// GradleTransitive returns explicit changes to locked dependencies without a
// declaration. Both the reviewer and the execution worker bind this exact set.
func (p *JavaPlan) GradleTransitive() map[string][2]string {
	changes := map[string][2]string{}
	for name, pair := range p.Locked {
		if pair[0] != pair[1] && p.Direct[name][0] == "" {
			changes[name] = pair
		}
	}
	return changes
}

// GradleImportReady admits one literal implementation-only project with
// matching compile and runtime dependency sets. No Gradle code is executed.
func (p *JavaPlan) GradleImportReady(files map[string][]byte) bool {
	if p == nil || p.Tool != "Gradle" || len(p.Files) == 0 || len(p.Direct) == 0 || len(p.Locked) > 32 || len(p.Locked) < len(p.Direct) {
		return false
	}
	key := "build.gradle"
	if _, ok := files[key]; !ok {
		key = "build.gradle.kts"
	}
	expected := 2
	if _, ok := files[gradleCatalogName]; ok {
		expected++
	}
	if len(files) != expected || len(files["gradle.lockfile"]) > 96<<10 {
		return false
	}
	block := gradleBlock.FindStringSubmatch(string(files[key]))
	if block == nil {
		return false
	}
	for raw := range strings.SplitSeq(block[1], "\n") {
		if line := strings.TrimSpace(raw); line != "" {
			if gradleReference.MatchString(line) && strings.HasPrefix(line, "implementation(") {
				continue
			}
			pin := gradlePin.FindStringSubmatch(line)
			if pin == nil || pin[1] != "implementation" {
				return false
			}
		}
	}
	lock, err := gradleGraph(files["gradle.lockfile"])
	if err != nil || lock["empty"][1] != "" {
		return false
	}
	for name, v := range p.Locked {
		if lock[name] != [2]string{v[0], "compileClasspath,runtimeClasspath"} {
			return false
		}
	}
	return true
}
