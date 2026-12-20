package rebuild

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"net/mail"
	"regexp"
	"slices"
	"strings"
)

// Component records evidence in the exact application tree used to form
// the new layer. This is deliberately narrower than an image-wide SBOM.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path"`
	Digest  string `json:"sha256"`
}
type Comparison struct {
	Basis    string            `json:"basis"`
	Manifest string            `json:"manifest"`
	Layer    string            `json:"layer"`
	Tool     string            `json:"tool"`
	Files    []Component       `json:"components"`
	Targets  map[string]string `json:"targets"`
	Unknown  int               `json:"unattributed"`
}

var pythonName = regexp.MustCompile("[-_.]+")
var invalidGraph = errors.New("invalid application component evidence")

// Compare recognizes only installed metadata or a uniquely pinned JAR.
// It never counts a lockfile entry or an unrecognized version as installed.
func (image *Image) Compare(tool string, files map[string][]byte, targets, approved map[string][2]string) (Comparison, error) {
	r := Comparison{Basis: "application-layer/v1", Manifest: image.Manifest, Layer: image.Layer, Tool: tool, Targets: map[string]string{}}
	if len(targets) < 1 || len(targets) > 32 {
		return r, invalidGraph
	}
	for n := range targets {
		r.Targets[n] = "unknown"
	}
	jars := make(map[string]string)
	for gav, pair := range approved {
		if _, exists := jars[pair[1]]; exists {
			jars[pair[1]] = ""
		} else {
			jars[pair[1]] = gav
		}
	}
	keys := make([]string, 0, len(files))
	for n := range files {
		keys = append(keys, n)
	}
	slices.Sort(keys)
	for _, path := range keys {
		data := files[path]
		var name, version string
		switch tool {
		case "pip":
			if !strings.HasSuffix(path, ".dist-info/METADATA") {
				continue
			}
			if len(data) > 1<<20 {
				return r, invalidGraph
			}
			m, err := mail.ReadMessage(bytes.NewReader(data))
			if err == nil && len(m.Header["Name"]) == 1 && len(m.Header["Version"]) == 1 {
				name = pythonName.ReplaceAllString(strings.ToLower(m.Header.Get("Name")), "-")
				version = m.Header.Get("Version")
			}
		case "npm", "pnpm", "yarn":
			if !strings.Contains("/"+path, "/node_modules/") || !strings.HasSuffix(path, "/package.json") {
				continue
			}
			var meta struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			}
			if json.Unmarshal(data, &meta) == nil && strings.HasSuffix("/"+path, "/node_modules/"+meta.Name+"/package.json") {
				name, version = meta.Name, meta.Version
			}
		case "Maven", "Gradle":
			if !strings.HasPrefix(path, "lib/") || !strings.HasSuffix(path, ".jar") {
				continue
			}
			gav := jars[strings.TrimPrefix(ociDigest(data), "sha256:")]
			if i := strings.LastIndexByte(gav, ':'); i > 0 {
				name, version = gav[:i], gav[i+1:]
			}
		default:
			return r, invalidGraph
		}
		if name == "" || version == "" || len(name) > 256 || len(version) > 128 || strings.ContainsAny(name+version, "\r\n\t\x00") {
			r.Unknown++
			continue
		}
		r.Files = append(r.Files, Component{name, version, path, strings.TrimPrefix(ociDigest(data), "sha256:")})
		if target, ok := targets[name]; ok {
			if version != target[1] {
				r.Targets[name] = "different"
			} else if r.Targets[name] != "different" {
				r.Targets[name] = "observed"
			}
		}
	}
	return r, nil
}
