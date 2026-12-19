package plan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/verify"
)

// SourceInput is a signed permission to preview an edit to specific bytes. Name
// selects a grammar only. It must never be opened as a filesystem path.
type SourceInput struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Edit contains just enough to reproduce the proposed replacement. Never
// copy surrounding source (possibly containing credentials) to the report.
type Edit struct {
	SourceInput
	Offset    int    `json:"byte_offset"`
	Before    string `json:"before"`
	After     string `json:"after"`
	Candidate string `json:"candidate_sha256"`
}

func fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (i SourceInput) Matches(data []byte) bool {
	return len(data) > 0 && len(data) <= 128<<10 && utf8.Valid(data) && bytes.IndexByte(data, 0) < 0 && i.SHA256 == fingerprint(data)
}

func (i SourceInput) edit(data []byte, offset int, before, after string) *Edit {
	if offset < 0 || before == after || before == "" || offset > len(data) || !bytes.HasPrefix(data[offset:], []byte(before)) {
		return nil
	}
	next := append(bytes.Clone(data[:offset]), after...)
	next = append(next, data[offset+len(before):]...)
	return &Edit{i, offset, before, after, fingerprint(next)}
}

var (
	numericRelease = regexp.MustCompile(`^(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$`)
	moduleName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]+(/[a-zA-Z0-9][a-zA-Z0-9._-]*)+$`)
	javaName       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*:[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

func validPair(eco, name, from, to string) bool {
	if len(name) > 214 || len(from) > 128 || len(to) > 128 || match.Compare(eco, to, from) <= 0 {
		return false
	}
	manager := map[string]verify.Manager{"deb": verify.ManagerAPT, "rpm": verify.ManagerDNF, "apk": verify.ManagerAPK, "pypi": verify.ManagerPip, "npm": verify.ManagerNPM}[eco]
	switch eco {
	case "deb", "apk", "rpm":
	case "pypi", "npm":
		if !numericRelease.MatchString(from) || !numericRelease.MatchString(to) {
			return false
		}
	case "golang":
		a, _, _ := strings.Cut(from, ".")
		b, _, _ := strings.Cut(to, ".")
		return a == b && moduleName.MatchString(name) && !strings.Contains(name, "..") && strings.HasPrefix(from, "v") && strings.HasPrefix(to, "v") && numericRelease.MatchString(from[1:]) && numericRelease.MatchString(to[1:])
	case "maven":
		return javaName.MatchString(name) && numericRelease.MatchString(from) && numericRelease.MatchString(to)
	default:
		return false
	}
	return verify.ValidatePackage(manager, name, from) == nil && verify.ValidatePackage(manager, name, to) == nil
}

// Preview accepts deliberately small source grammars. Unsupported syntax,
// multiple declarations and global substitutions all fail closed.
func (i SourceInput) Preview(data []byte, eco, name, from, to string) *Edit {
	if !i.Matches(data) || !validPair(eco, name, from, to) {
		return nil
	}
	text := string(data)
	var needle string
	switch i.Name {
	case "requirements.in", "requirements.txt", "requirements.lock":
		if eco != "pypi" {
			return nil
		}
		needle = name + "==" + from
		normalized := func(s string) string { return strings.ToLower(pythonSeparator.ReplaceAllString(s, "-")) }
		found := false
		for line := range strings.SplitSeq(text, "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			found = found || line == needle
			k, v, ok := strings.Cut(line, "==")
			if !ok || verify.ValidatePackage(verify.ManagerPip, k, v) != nil || normalized(k) == normalized(name) && line != needle {
				return nil
			}
		}
		if !found {
			return nil
		}
	case "package.json":
		if eco != "npm" || !npmDependency(data, name, from) {
			return nil
		}
		needle = "\"" + name + "\":\"" + from + "\""
		if !strings.Contains(text, needle) {
			needle = "\"" + name + "\": \"" + from + "\""
		}
		if strings.Count(text, "\""+name+"\"") != 1 {
			return nil
		}
	case "go.mod":
		if eco != "golang" || !simpleModule.MatchString(text) {
			return nil
		}
		needle = "require " + name + " " + from
		if !strings.HasSuffix(strings.TrimSuffix(text, "\n"), needle) {
			return nil
		}
	case "pom.xml":
		if eco != "maven" {
			return nil
		}
		g, a, _ := strings.Cut(name, ":")
		needle = "<dependency><groupId>" + g + "</groupId><artifactId>" + a + "</artifactId><version>" + from + "</version></dependency>"
		prefix, suffix, ok := strings.Cut(strings.TrimSpace(text), needle)
		if !ok || !simplePom.MatchString(prefix) || suffix != "</dependencies></project>" {
			return nil
		}
	case "build.gradle":
		if eco != "maven" {
			return nil
		}
		needle = "implementation '" + name + ":" + from + "'"
		if strings.TrimSpace(text) != "dependencies { "+needle+" }" {
			return nil
		}
	case "Containerfile", "Dockerfile":
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "FROM ") || !strings.Contains(lines[0], "@sha256:") || verify.ValidateImageRef(strings.TrimPrefix(lines[0], "FROM ")) != nil {
			return nil
		}
		switch eco {
		case "deb":
			needle = "RUN apt-get update && apt-get install -y --no-install-recommends " + name + "=" + from
		case "apk":
			needle = "RUN apk add --no-cache " + name + "=" + from
		case "rpm":
			needle = "RUN dnf install -y " + name + "-" + from
		default:
			return nil
		}
		if lines[1] != needle {
			return nil
		}
	default:
		return nil
	}
	if strings.Count(text, needle) != 1 {
		return nil
	}
	return i.edit(data, strings.Index(text, needle)+strings.LastIndex(needle, from), from, to)
}

// Allow a literal Maven header, never expressions, nested management
// sections or imported code. Match the complete document.
var simplePom = regexp.MustCompile(`^<project>(<modelVersion>4[.]0[.]0</modelVersion><groupId>[a-zA-Z0-9_.-]+</groupId><artifactId>[a-zA-Z0-9_.-]+</artifactId><version>[a-zA-Z0-9_.-]+</version>)?<dependencies>$`)

var pythonSeparator = regexp.MustCompile(`[-_.]+`)
var simpleModule = regexp.MustCompile(`^module [A-Za-z0-9./_-]+\n+(go [0-9.]+\n+)?require [A-Za-z0-9./_-]+ v[0-9.]+\n?$`)

func npmDependency(data []byte, name, from string) bool {
	var p struct {
		Dependencies map[string]string `json:"dependencies"`
		Dev          map[string]string `json:"devDependencies"`
		Peer         map[string]string `json:"peerDependencies"`
		Optional     map[string]string `json:"optionalDependencies"`
		Overrides    map[string]any    `json:"overrides"`
		Resolutions  map[string]any    `json:"resolutions"`
	}
	return !bytes.Contains(data, []byte("\\")) && json.Unmarshal(data, &p) == nil && p.Dependencies[name] == from && p.Dev[name] == "" && p.Peer[name] == "" && p.Optional[name] == "" && len(p.Overrides) == 0 && len(p.Resolutions) == 0
}

// FilterPreview only patches a unique explicit Unconfined scalar. A signed
// values file may represent a Helm chart, but only a rendered Pod can show
// whether the chart actually consumes the value.
func (i SourceInput) FilterPreview(data []byte, namespace, container, digest string) *Edit {
	if !i.Matches(data) || bytes.Contains(data, []byte("\\")) || bytes.Count(data, []byte(`"Unconfined"`)) != 1 {
		return nil
	}
	type policy struct {
		Profile struct {
			Type string `json:"type"`
		} `json:"seccompProfile"`
	}
	var selected policy
	switch i.Name {
	case "values.json":
		var values struct {
			Security policy `json:"securityContext"`
		}
		if json.Unmarshal(data, &values) != nil {
			return nil
		}
		selected = values.Security
	case "pod.json":
		var pod struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				Containers []struct {
					Name     string `json:"name"`
					Image    string `json:"image"`
					Security policy `json:"securityContext"`
				} `json:"containers"`
			} `json:"spec"`
		}
		if json.Unmarshal(data, &pod) != nil || pod.APIVersion != "v1" || pod.Kind != "Pod" || pod.Metadata.Namespace != namespace {
			return nil
		}
		matches := 0
		for _, c := range pod.Spec.Containers {
			if c.Name == container {
				matches++
				if !strings.HasSuffix(c.Image, "@"+digest) {
					return nil
				}
				selected = c.Security
			}
		}
		if matches != 1 {
			return nil
		}
	default:
		return nil
	}
	if selected.Profile.Type != "Unconfined" {
		return nil
	}
	return i.edit(data, bytes.Index(data, []byte(`"Unconfined"`))+1, "Unconfined", "RuntimeDefault")
}
