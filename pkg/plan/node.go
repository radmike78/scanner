package plan

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/pkg/verify"
)

// NodePlan records requests against one single-version Node graph. It is
// neither a compatibility claim nor a lock. The offline native solver must
// reproduce the original graph and resolve the requested candidate.
type NodePlan struct {
	Tool       string               `json:"tool"`
	Files      []ChangeSet          `json:"files"`
	Inputs     map[string]string    `json:"inputs"`
	Workspaces []string             `json:"workspaces"`
	Inventory  map[string]string    `json:"inventory"`
	Direct     map[string][2]string `json:"direct"`
	Transitive map[string][2]string `json:"transitive"`
	LockSHA256 string               `json:"lock_sha256"`
}

type nodeEntry struct {
	PackageManager   string            `json:"packageManager"`
	Pnpm             map[string]any    `json:"pnpm"`
	InstallConfig    map[string]any    `json:"installConfig"`
	DependenciesMeta map[string]any    `json:"dependenciesMeta"`
	Name             string            `json:"name"`
	Version          string            `json:"version"`
	Dependencies     map[string]string `json:"dependencies"`
	Workspaces       []string          `json:"workspaces"`
	Integrity        string            `json:"integrity"`
	Resolved         string            `json:"resolved"`
	Link             bool              `json:"link"`
	Dev              map[string]string `json:"devDependencies"`
	Peer             map[string]string `json:"peerDependencies"`
	Optional         map[string]string `json:"optionalDependencies"`
	Overrides        map[string]any    `json:"overrides"`
	Resolutions      map[string]any    `json:"resolutions"`
	Bundle           any               `json:"bundleDependencies"`
	Bundled          any               `json:"bundledDependencies"`
	Install          bool              `json:"hasInstallScript"`
}

var nodeRequirement = regexp.MustCompile(`^[~^]?(0|[1-9][0-9]{0,7})([.](0|[1-9][0-9]{0,7})){2}$`)
var nodeWorkspace = regexp.MustCompile(`^(packages|apps)/[a-z0-9][a-z0-9_-]{0,62}$`)

func nodeName(name string) bool {
	return name != "node_modules" && name != "constructor" && name != "prototype" &&
		verify.ValidatePackage(verify.ManagerNPM, name, "1.0.0") == nil && strings.ToLower(name) == name
}

func (e nodeEntry) supported() bool {
	return !e.Link && !e.Install && numericRelease.MatchString(e.Version) && len(e.Dev) == 0 &&
		len(e.Peer) == 0 && len(e.Optional) == 0 && len(e.Overrides) == 0 && len(e.Resolutions) == 0 &&
		e.Bundle == nil && e.Bundled == nil
}

func (e nodeEntry) pinned(name string) bool {
	encoded, ok := strings.CutPrefix(e.Integrity, "sha512-")
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	_, leaf, scoped := strings.Cut(name, "/")
	if !scoped {
		leaf = name
	}
	return e.supported() && len(e.Workspaces) == 0 && (e.Name == "" || e.Name == name) &&
		ok && err == nil && len(data) == 64 && encoded == base64.StdEncoding.EncodeToString(data) &&
		e.Resolved == "https://registry.npmjs.org/"+name+"/-/"+leaf+"-"+e.Version+".tgz"
}

// CoordinateNode takes already authenticated files, never filesystem paths.
// Unchanged manifests and the original lock remain bound to the plan too.
func CoordinateNode(sources map[string][]byte, targets map[string][2]string) (*NodePlan, map[string][]byte, error) {
	return coordinateNode(sources, targets, false)
}

func coordinateNode(sources map[string][]byte, targets map[string][2]string, verification bool) (*NodePlan, map[string][]byte, error) {
	bad := errors.New("Node requires matching exact manifests and one supported integrity-pinned lock")
	if len(sources) < 2 || len(sources) > 16 || !verification && len(targets) == 0 || len(targets) > 256 {
		return nil, nil, bad
	}
	p := &NodePlan{Inputs: map[string]string{}, Inventory: map[string]string{}, Direct: map[string][2]string{}, Transitive: map[string][2]string{}}
	for name, data := range sources {
		input := SourceInput{name, fingerprint(data)}
		if !input.Matches(data) {
			return nil, nil, bad
		}
		p.Inputs[name] = input.SHA256
	}
	p.Tool = "npm"
	p.LockSHA256 = p.Inputs["package-lock.json"]
	var lock struct {
		Version  int                  `json:"lockfileVersion"`
		Packages map[string]nodeEntry `json:"packages"`
	}
	if p.LockSHA256 == "" {
		p.Tool = "pnpm"
		p.LockSHA256 = p.Inputs["pnpm-lock.yaml"]
		if p.LockSHA256 == "" {
			p.Tool = "yarn"
			p.LockSHA256 = p.Inputs["yarn.lock"]
		}
		lock.Packages = nativeEntries(sources, p.Tool)
		if lock.Packages == nil {
			return nil, nil, bad
		}
	} else if json.Unmarshal(sources["package-lock.json"], &lock) != nil || lock.Version != 3 || len(lock.Packages) > 300 {
		return nil, nil, bad
	}
	root := lock.Packages[""]
	p.Workspaces = slices.Clone(root.Workspaces)
	// Resolve the one-level monorepo pattern from the authenticated inputs.
	// A missing workspace is rejected by the lock and link checks below.
	if len(root.Workspaces) == 1 && (root.Workspaces[0] == "packages/*" || root.Workspaces[0] == "apps/*") {
		p.Workspaces = nil
		for key := range sources {
			if dir, ok := strings.CutSuffix(key, "/package.json"); ok && strings.HasPrefix(dir, strings.TrimSuffix(root.Workspaces[0], "*")) {
				p.Workspaces = append(p.Workspaces, dir)
			}
		}
		if len(p.Workspaces) == 0 {
			return nil, nil, bad
		}
	}
	if len(p.Workspaces)+2 != len(sources) {
		return nil, nil, bad
	}
	slices.Sort(p.Workspaces)
	seen := map[string]bool{}
	direct := map[string]string{}
	files := map[string][]byte{}
	for _, dir := range append([]string{""}, p.Workspaces...) {
		key := "package.json"
		if dir != "" {
			if !nodeWorkspace.MatchString(dir) {
				return nil, nil, bad
			}
			key = dir + "/package.json"
		}
		data := sources[key]
		var m nodeEntry
		entry := lock.Packages[dir]
		// npm omits a workspace's name when it matches the directory.
		if dir != "" && entry.Name == "" {
			_, entry.Name, _ = strings.Cut(dir, "/")
		}
		if files[key] != nil || json.Unmarshal(data, &m) != nil || !m.supported() || !entry.supported() ||
			!nodeName(m.Name) || seen[m.Name] || m.Name != entry.Name || m.Version != entry.Version ||
			!maps.Equal(m.Dependencies, entry.Dependencies) || !slices.Equal(m.Workspaces, entry.Workspaces) ||
			(dir != "" && len(m.Workspaces) > 0) {
			return nil, nil, bad
		}
		seen[m.Name] = true
		if dir != "" {
			link := lock.Packages["node_modules/"+m.Name]
			if !link.Link || link.Resolved != dir || len(link.Dependencies) != 0 || link.Version != "" || link.Integrity != "" {
				return nil, nil, bad
			}
			delete(lock.Packages, "node_modules/"+m.Name)
		}
		delete(lock.Packages, dir)
		var edits []Edit
		input := SourceInput{key, p.Inputs[key]}
		for _, name := range slices.Sorted(maps.Keys(m.Dependencies)) {
			v := m.Dependencies[name]
			if !nodeName(name) || !numericRelease.MatchString(v) || direct[name] != "" && direct[name] != v {
				return nil, nil, bad
			}
			direct[name] = v
			if pair, ok := targets[name]; ok {
				preview := SourceInput{"package.json", input.SHA256}
				edit := preview.Preview(data, "npm", name, pair[0], pair[1])
				if edit == nil {
					return nil, nil, bad
				}
				edit.SourceInput = input
				edits = append(edits, *edit)
				p.Direct[name] = pair
			}
		}
		if len(edits) > 0 {
			c := input.Combine(data, edits)
			if c == nil {
				return nil, nil, bad
			}
			p.Files = append(p.Files, *c)
			for _, edit := range slices.Backward(c.Edits) {
				data = nodeEditBytes(data, edit)
			}
			if fingerprint(data) != c.Candidate {
				return nil, nil, bad
			}
		}
		files[key] = data
	}
	queue := slices.Sorted(maps.Keys(direct))
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if _, ok := p.Inventory[name]; ok {
			continue
		}
		key := "node_modules/" + name
		e := lock.Packages[key]
		if !nodeName(name) || seen[name] || !e.pinned(name) || direct[name] != "" && direct[name] != e.Version {
			return nil, nil, bad
		}
		p.Inventory[name] = e.Version
		delete(lock.Packages, key)
		for child, req := range e.Dependencies {
			if !nodeName(child) || !nodeRequirement.MatchString(req) {
				return nil, nil, bad
			}
			installed := p.Inventory[child]
			if installed == "" {
				installed = lock.Packages["node_modules/"+child].Version
			}
			if numericRelease.MatchString(req) && installed != req {
				return nil, nil, bad
			}
			// pnpm snapshots record resolved versions, not package constraints.
			if p.Tool != "pnpm" && numericRelease.MatchString(req) && targets[name][1] == "" && targets[child][1] != "" && targets[child][1] != req {
				return nil, nil, errors.New("a retained parent pins a conflicting npm dependency")
			}
			queue = append(queue, child)
		}
	}
	if len(lock.Packages) != 0 {
		return nil, nil, bad
	}
	for name, pair := range targets {
		if p.Inventory[name] != pair[0] || !validPair("npm", name, pair[0], pair[1]) {
			return nil, nil, bad
		}
		if direct[name] == "" {
			p.Transitive[name] = pair
		}
	}
	return p, files, nil
}

func nodeEditBytes(data []byte, e Edit) []byte {
	out := make([]byte, 0, len(data)-len(e.Before)+len(e.After))
	out = append(out, data[:e.Offset]...)
	out = append(out, e.After...)
	return append(out, data[e.Offset+len(e.Before):]...)
}
