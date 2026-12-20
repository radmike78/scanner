package report

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/ingest"
)

// FileInventory is deliberately distinct from a container manifest. File
// identity is a claim until independently checked against the artifact.
type FileInventory struct {
	Captured     time.Time     `json:"inventory_at"`
	Name         string        `json:"name"`
	Generator    string        `json:"generator"`
	Distribution string        `json:"distribution,omitempty"`
	Architecture string        `json:"architecture,omitempty"`
	Packages     []FilePackage `json:"packages"`
	Dependencies []Dependency  `json:"dependencies,omitempty"`
	Gaps         int           `json:"gaps"`
}
type FilePackage struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	PURL         string   `json:"purl"`
	Licenses     []string `json:"licenses,omitempty"`
	Hashes       []string `json:"hashes,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
}
type Dependency struct {
	From string `json:"from"`
	To   string `json:"to"`
}
type sum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

const syftVersion = "1.57.2"

func (v *FileInventory) valid() bool {
	if !label(v.Name) || v.Generator != "syft "+syftVersion || v.Gaps < 0 || len(v.Packages) > maxObservations || len(v.Dependencies) > maxObservations || len(v.Packages) == 0 && v.Gaps == 0 {
		return false
	}
	for _, s := range []string{v.Distribution, v.Architecture} {
		if s != "" && !label(s) {
			return false
		}
	}
	seen := map[string]bool{}
	for _, p := range v.Packages {
		if seen[p.ID] || !label(p.ID) || !label(p.Name) || !label(p.Version) || p.Architecture != "" && !label(p.Architecture) || !label(p.PURL) || !strings.HasPrefix(p.PURL, "pkg:") {
			return false
		}
		seen[p.ID] = true
		for _, values := range [][]string{p.Licenses, p.Hashes} {
			if len(values) > 64 {
				return false
			}
			for _, s := range values {
				if !label(s) {
					return false
				}
			}
		}
	}
	for _, d := range v.Dependencies {
		if !seen[d.From] || !seen[d.To] {
			return false
		}
	}
	return true
}
func (v *FileInventory) add(p FilePackage) {
	if p.ID == "" || p.Name == "" || p.Version == "" || p.Version == "NOASSERTION" || !strings.HasPrefix(p.PURL, "pkg:") {
		v.Gaps++
		return
	}
	// Preserve the raw PURL. New npm imports retain their scope even if
	// the SBOM producer supplied a separate namespace and a bare leaf.
	if strings.HasPrefix(p.PURL, "pkg:npm/") {
		p.Name = npmSBOMName(p.PURL, p.Name, p.Version, "")
	}
	v.Packages = append(v.Packages, p)
}
func (v *FileInventory) items() ([]component, error) {
	var out []component
	for _, p := range v.Packages {
		kind, path, ok := strings.Cut(strings.TrimPrefix(p.PURL, "pkg:"), "/")
		if !ok || !engineName.MatchString(kind) || strings.Contains(p.PURL, "#") {
			return nil, invalidExternal
		}
		// Do not rename components in previously recorded inventories.
		if kind == "npm" {
			if npmSBOMName(p.PURL, p.Name, p.Version, "") == "" {
				return nil, invalidExternal
			}
		} else if !matchesPURL(path, p.Name, p.Version) {
			return nil, invalidExternal
		}
		out = append(out, component{ID: p.ID, Name: p.Name, Type: ingest.PackageType(kind), Version: p.Version})
	}
	_, err := indexComponents(out)
	return out, err
}

// Require a single exact namespace and an unambiguous package name.
// An escaped slash must never turn one segment into a different scope.
func npmSBOMName(purl, name, version, group string) string {
	path := strings.TrimPrefix(purl, "pkg:npm/")
	pathName, _, ok := strings.Cut(path, "@")
	if !ok || !strings.HasPrefix(purl, "pkg:npm/") {
		return ""
	}
	if !strings.Contains(pathName, "/") {
		if group != "" || strings.ContainsAny(name, "/@") || !matchesPURL(path, name, version) {
			return ""
		}
		return name
	}
	scope, leaf, _ := strings.Cut(pathName, "/")
	full := "@" + strings.TrimPrefix(scope, "%40") + "/" + leaf
	if !scopedNPM.MatchString(full) || (group != "" && group+"/"+leaf != full) ||
		(name != full && name != leaf) || purl != advisoryPURL("npm", full)+"@"+version ||
		!matchesPURL(path, leaf, version) || strings.ContainsAny(version, "/?#") {
		return ""
	}
	return full
}

func matchesPURL(path, name, version string) bool {
	base, _, _ := strings.Cut(path, "?")
	path, raw, ok := strings.Cut(base, "@")
	n, err := url.PathUnescape(path[strings.LastIndex(path, "/")+1:])
	ver, e := url.PathUnescape(raw)
	return ok && err == nil && e == nil && ver == version && n == name && !strings.Contains(raw, "@") && !strings.Contains(path, "//")
}

func fileSBOM(format string, b []byte, subject string) (*FileInventory, error) {
	v := &FileInventory{Generator: "syft " + syftVersion}
	switch format {
	case "syft":
		var d struct {
			Source struct {
				Name     string `json:"name"`
				Type     string `json:"type"`
				Version  string `json:"version"`
				Metadata struct {
					Digests []sum `json:"digests"`
				} `json:"metadata"`
			} `json:"source"`
			Distro struct {
				ID           string `json:"id"`
				Version      string `json:"versionID"`
				Architecture string `json:"architecture"`
			} `json:"distro"`
			Descriptor struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"descriptor"`
			Schema struct {
				Version string `json:"version"`
			} `json:"schema"`
			Artifacts []struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				Version  string `json:"version"`
				PURL     string `json:"purl"`
				Metadata struct {
					Architecture string `json:"architecture"`
					Digests      []sum  `json:"digests"`
				} `json:"metadata"`
				Licenses []struct {
					Value string `json:"value"`
				} `json:"licenses"`
			} `json:"artifacts"`
			Unknowns  []struct{} `json:"unknowns"`
			Relations []struct {
				Parent string `json:"parent"`
				Child  string `json:"child"`
				Type   string `json:"type"`
			} `json:"artifactRelationships"`
		}
		if json.Unmarshal(b, &d) != nil || d.Source.Type != "file" || d.Source.Version != subject || d.Descriptor.Name != "syft" || d.Descriptor.Version != syftVersion || d.Schema.Version != "16.1.13" || d.Artifacts == nil {
			return nil, invalidExternal
		}
		count := 0
		for _, h := range d.Source.Metadata.Digests {
			if h.Algorithm == "sha256" {
				count++
				if "sha256:"+h.Value != subject {
					return nil, invalidExternal
				}
			}
		}
		if count != 1 {
			return nil, invalidExternal
		}
		v.Name = d.Source.Name
		v.Distribution = strings.TrimSpace(d.Distro.ID + " " + d.Distro.Version)
		v.Architecture = d.Distro.Architecture
		v.Gaps = len(d.Unknowns)
		for _, a := range d.Artifacts {
			p := FilePackage{ID: a.ID, Name: a.Name, Version: a.Version, PURL: a.PURL, Architecture: a.Metadata.Architecture}
			for _, l := range a.Licenses {
				p.Licenses = append(p.Licenses, l.Value)
			}
			for _, h := range a.Metadata.Digests {
				p.Hashes = append(p.Hashes, h.Algorithm+":"+h.Value)
			}
			v.add(p)
		}
		for _, r := range d.Relations {
			if r.Type == "dependency-of" {
				v.Dependencies = append(v.Dependencies, Dependency{r.Child, r.Parent})
			}
		}
	case "cyclonedx":
		// Legacy container profiles may describe tools as an array.
		var check struct {
			Metadata struct {
				Component struct {
					Type string `json:"type"`
				} `json:"component"`
			} `json:"metadata"`
		}
		if json.Unmarshal(b, &check) != nil {
			return nil, invalidExternal
		}
		if check.Metadata.Component.Type != "file" {
			return nil, nil
		}
		type part struct {
			ID      string `json:"bom-ref"`
			Group   string `json:"group"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
			PURL    string `json:"purl"`
			Hashes  []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
			Licenses []struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
				Expression string `json:"expression"`
			} `json:"licenses"`
			Nested []part `json:"components"`
		}
		var d struct {
			Format   string `json:"bomFormat"`
			Spec     string `json:"specVersion"`
			Metadata struct {
				Root  part `json:"component"`
				Tools struct {
					Components []part `json:"components"`
				} `json:"tools"`
			} `json:"metadata"`
			Components      []part     `json:"components"`
			Vulnerabilities []struct{} `json:"vulnerabilities"`
			Dependencies    []struct {
				Ref     string   `json:"ref"`
				Targets []string `json:"dependsOn"`
			} `json:"dependencies"`
		}
		if json.Unmarshal(b, &d) != nil {
			return nil, invalidExternal
		}
		root := d.Metadata.Root
		if root.ID == "" || d.Format != "CycloneDX" || d.Spec != "1.7" || root.Version != subject || len(root.Nested) != 0 || len(d.Vulnerabilities) > 0 || !slices.ContainsFunc(d.Metadata.Tools.Components, func(p part) bool { return p.Name == "syft" && p.Version == syftVersion }) {
			return nil, invalidExternal
		}
		for _, h := range root.Hashes {
			if h.Alg == "SHA-256" && "sha256:"+strings.ToLower(h.Content) != subject {
				return nil, invalidExternal
			}
		}
		v.Name = root.Name
		for _, c := range d.Components {
			if c.Type == "file" {
				for _, child := range c.Nested {
					if child.Type != "file" || len(child.Nested) > 0 {
						return nil, invalidExternal
					}
				}
				continue
			}
			if len(c.Nested) > 0 || c.ID == root.ID {
				return nil, invalidExternal
			}
			if strings.HasPrefix(c.PURL, "pkg:npm/") && c.Group != "" && npmSBOMName(c.PURL, c.Name, c.Version, c.Group) == "" {
				return nil, invalidExternal
			}
			p := FilePackage{ID: c.ID, Name: c.Name, Version: c.Version, PURL: c.PURL}
			for _, l := range c.Licenses {
				for _, s := range []string{l.License.ID, l.License.Name, l.Expression} {
					if s != "" {
						p.Licenses = append(p.Licenses, s)
					}
				}
			}
			for _, h := range c.Hashes {
				p.Hashes = append(p.Hashes, h.Alg+":"+h.Content)
			}
			v.add(p)
		}
		for _, r := range d.Dependencies {
			if r.Ref != root.ID {
				for _, target := range r.Targets {
					v.Dependencies = append(v.Dependencies, Dependency{r.Ref, target})
				}
			}
		}
	case "spdx":
		var d struct {
			Spec     string   `json:"spdxVersion"`
			ID       string   `json:"SPDXID"`
			Roots    []string `json:"documentDescribes"`
			Creation struct {
				Creators []string `json:"creators"`
			} `json:"creationInfo"`
			Packages []struct {
				ID      string `json:"SPDXID"`
				Name    string `json:"name"`
				Version string `json:"versionInfo"`
				Purpose string `json:"primaryPackagePurpose"`
				License string `json:"licenseDeclared"`
				Hashes  []struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"checksumValue"`
				} `json:"checksums"`
				Refs []struct {
					Type  string `json:"referenceType"`
					Value string `json:"referenceLocator"`
				} `json:"externalRefs"`
			} `json:"packages"`
			Relations []struct {
				From string `json:"spdxElementId"`
				To   string `json:"relatedSpdxElement"`
				Type string `json:"relationshipType"`
			} `json:"relationships"`
		}
		if json.Unmarshal(b, &d) != nil {
			return nil, invalidExternal
		}
		file := false
		for _, p := range d.Packages {
			if p.Purpose == "FILE" && (len(d.Roots) == 0 || slices.Contains(d.Roots, p.ID)) {
				file = true
			}
		}
		if !file {
			return nil, nil
		}
		for _, r := range d.Relations {
			switch r.Type {
			case "DESCRIBES":
				if r.From == d.ID {
					d.Roots = append(d.Roots, r.To)
				}
			case "DEPENDS_ON":
				v.Dependencies = append(v.Dependencies, Dependency{r.From, r.To})
			case "DEPENDENCY_OF":
				v.Dependencies = append(v.Dependencies, Dependency{r.To, r.From})
			}
		}
		if d.Spec != "SPDX-2.3" || len(d.Roots) != 1 || d.ID != "SPDXRef-DOCUMENT" || !slices.Contains(d.Creation.Creators, "Tool: syft-"+syftVersion) {
			return nil, invalidExternal
		}
		hashes := 0
		for _, a := range d.Packages {
			if a.ID == d.Roots[0] {
				if a.Purpose != "FILE" || a.Version != subject || v.Name != "" {
					return nil, invalidExternal
				}
				v.Name = a.Name
				for _, h := range a.Hashes {
					if h.Algorithm == "SHA256" {
						hashes++
						if "sha256:"+h.Value != subject {
							return nil, invalidExternal
						}
					}
				}
				continue
			}
			p := FilePackage{ID: a.ID, Name: a.Name, Version: a.Version}
			if a.License != "" && a.License != "NOASSERTION" {
				p.Licenses = []string{a.License}
			}
			for _, h := range a.Hashes {
				p.Hashes = append(p.Hashes, h.Algorithm+":"+h.Value)
			}
			for _, ref := range a.Refs {
				if ref.Type == "purl" {
					if p.PURL != "" {
						return nil, invalidExternal
					}
					p.PURL = ref.Value
				}
			}
			v.add(p)
		}
		if hashes != 1 {
			return nil, invalidExternal
		}
	default:
		return nil, invalidExternal
	}
	if len(v.Packages) == 0 {
		v.Gaps++
	}
	if !v.valid() {
		return nil, invalidExternal
	}
	return v, nil
}

// FileSet retains original Syft outputs byte for byte in the results envelope.
func FileSet(id, app string, at time.Time, docs map[string][]byte) ([]byte, error) {
	if len(docs) != 3 || len(docs["syft"]) == 0 || len(docs["cyclonedx"]) == 0 || len(docs["spdx"]) == 0 {
		return nil, invalidExternal
	}
	raw, err := json.Marshal(resultDocument{Schema: "krino.results/v1", Captured: at, Assets: []resultAsset{{ID: id, App: app, Documents: docs}}}, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	if _, err = ImportResults(bytes.NewReader(raw), io.Discard); err != nil {
		return nil, err
	}
	return raw, nil
}

// FileRecord validates all originals again before comparing or verifying.
type FileRecord struct {
	Artifact    string            `json:"artifact"`
	Application string            `json:"application"`
	Captured    time.Time         `json:"captured_at"`
	Inventory   *FileInventory    `json:"inventory"`
	Sources     map[string]string `json:"sources"`
	Documents   map[string][]byte `json:"-"`
}

func ReadFiles(b []byte) (FileRecord, error) {
	var out bytes.Buffer
	if _, err := ImportResults(bytes.NewReader(b), &out); err != nil {
		return FileRecord{}, err
	}
	var d resultDocument
	var s snapshot
	if json.Unmarshal(b, &d) != nil || len(d.Assets) != 1 || json.Unmarshal(out.Bytes(), &s) != nil || s.Assets[0].Imported == nil || s.Assets[0].Imported.File == nil {
		return FileRecord{}, invalidExternal
	}
	a := d.Assets[0]
	v := s.Assets[0].Imported
	return FileRecord{a.ID, a.App, d.Captured, v.File, v.Sources, a.Documents}, nil
}

// ReassessFiles compares externally adjudicated observations with a saved
// inventory. The caller authenticates the entire update before invoking this.
// Never refresh inventory time or grant full coverage from a review.
func ReassessFiles(previous, update []byte, now time.Time) (*Portfolio, error) {
	old, err := ReadFiles(previous)
	if err != nil {
		return nil, err
	}
	next, err := ReadFiles(update)
	if err != nil {
		return nil, err
	}
	if old.Application != next.Application || old.Artifact != next.Artifact || !old.Inventory.Captured.Equal(next.Inventory.Captured) || !old.Captured.Before(next.Captured) || next.Captured.After(now) || now.Sub(next.Captured) >= 24*time.Hour || len(old.Sources) != 3 || !maps.Equal(old.Sources, next.Sources) {
		return nil, invalidExternal
	}
	read := func(b []byte) (*Portfolio, string, error) {
		var out bytes.Buffer
		var d resultDocument
		if _, err := ImportResults(bytes.NewReader(b), &out); err != nil {
			return nil, "", err
		}
		if json.Unmarshal(b, &d) != nil || len(d.Assets[0].Requires) > 0 {
			return nil, "", invalidExternal
		}
		feed := ""
		if runs := d.Assets[0].Runs; len(runs) > 0 {
			feed = runs[0].Feed
		}
		p, err := ReadPortfolio(&out, false, "")
		return p, feed, err
	}
	prior, from, err := read(previous)
	if err != nil {
		return nil, err
	}
	p, to, err := read(update)
	if err != nil {
		return nil, err
	}
	if to == "" || to == from {
		return nil, invalidExternal
	}
	if err = p.Compare(prior); err != nil {
		return nil, err
	}
	return p, nil
}
