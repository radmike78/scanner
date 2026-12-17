package automation

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"slices"
	"strings"
)

// Replay the worker's multiset comparison from native Syft output. Changes in
// a layer's coordinates are expected. Changes in license declarations are not.
type inventoryKey struct{ Package, Version, License string }
type trialInventory map[inventoryKey]int

type trialManifest struct {
	Version int               `json:"schemaVersion"`
	Media   string            `json:"mediaType"`
	Config  trialDescriptor   `json:"config"`
	Layers  []trialDescriptor `json:"layers"`
}
type trialDescriptor struct {
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	Media  string `json:"mediaType"`
}
type trialConfig struct {
	OS       string                    `json:"os"`
	Arch     string                    `json:"architecture"`
	Settings map[string]jsontext.Value `json:"config"`
	RootFS   struct {
		Type string   `json:"type"`
		IDs  []string `json:"diff_ids"`
	} `json:"rootfs"`
}
type trialFile struct {
	Location struct {
		Path  string `json:"path"`
		Layer string `json:"layerID"`
	} `json:"location"`
	Metadata struct {
		Mode int    `json:"mode"`
		Type string `json:"type"`
		Size int64  `json:"size"`
	} `json:"metadata"`
	Digests []struct {
		Algorithm string `json:"algorithm"`
		Value     string `json:"value"`
	} `json:"digests"`
}

func (s *trialSyft) application(pin, layer string) bool {
	if !hash.MatchString(pin) {
		return false
	}
	found := false
	for _, file := range s.Files {
		if file.Location.Path != "/opt/krino/probe" {
			continue
		}
		if found || file.Location.Layer != layer || file.Metadata.Mode != 555 || file.Metadata.Type != "RegularFile" || file.Metadata.Size < 1 || file.Metadata.Size > 32<<20 {
			return false
		}
		for _, value := range file.Digests {
			if value.Algorithm != "sha256" {
				continue
			}
			if found || value.Value != pin {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return found
}

type trialSyft struct {
	Files      []trialFile `json:"files"`
	Descriptor struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"descriptor"`
	Schema struct {
		Version string `json:"version"`
	} `json:"schema"`
	Distro struct {
		ID      string `json:"id"`
		Version string `json:"versionID"`
	} `json:"distro"`
	Source struct {
		Type     string `json:"type"`
		Metadata struct {
			Manifest   []byte `json:"manifest"`
			Config     []byte `json:"config"`
			ManifestID string `json:"manifestDigest"`
			ImageID    string `json:"imageID"`
			OS         string `json:"os"`
			Arch       string `json:"architecture"`
		} `json:"metadata"`
	} `json:"source"`
	Artifacts []struct {
		Name     string                      `json:"name"`
		Type     string                      `json:"type"`
		Version  string                      `json:"version"`
		Licenses []map[string]jsontext.Value `json:"licenses"`
	} `json:"artifacts"`
}

func (m *trialManifest) matches(s imageStage) bool {
	if m.Version != 2 || m.Media != "application/vnd.oci.image.manifest.v1+json" ||
		m.Config.Digest != "sha256:"+s.ImageID || m.Config.Media != "application/vnd.oci.image.config.v1+json" ||
		m.Config.Size < 1 || m.Config.Size > 2<<20 || len(m.Layers) == 0 || len(m.Layers) > 64 {
		return false
	}
	var total int64
	for _, layer := range m.Layers {
		if layer.Media != "application/vnd.oci.image.layer.v1.tar+gzip" || !artifactID.MatchString(layer.Digest) || layer.Size <= 0 || layer.Size > 512<<20 {
			return false
		}
		total += layer.Size
	}
	return total == s.Bytes && total <= 512<<20
}

func (c *trialConfig) matches(s imageStage, layers int) bool {
	if c.OS != "linux" || c.Arch != "amd64" || c.RootFS.Type != "layers" || len(c.RootFS.IDs) != layers {
		return false
	}
	for _, id := range c.RootFS.IDs {
		if !artifactID.MatchString(id) {
			return false
		}
	}
	for k := range c.Settings {
		if _, ok := s.Config[k]; !ok {
			return false
		}
	}
	for field, pin := range s.Config {
		raw := c.Settings[field]
		if raw == nil {
			raw = jsontext.Value("null")
		}
		if raw.Format(jsontext.ReorderRawObjects(true)) != nil || digest(raw) != pin {
			return false
		}
	}
	return string(c.Settings["User"]) == `"65532:65532"` && string(c.Settings["Entrypoint"]) == `["/opt/krino/probe"]` && string(c.Settings["WorkingDir"]) == `"/opt/krino"` && c.Settings["Volumes"] == nil
}

func trialStream(family string) string {
	switch family {
	case "debian":
		return "13"
	case "ubuntu":
		return "24.04"
	case "alpine":
		return "3.24"
	}
	return ""
}

func (doc *trialSyft) inventory(s imageStage, family string, manifest []byte, m trialManifest) (trialInventory, *trialConfig) {
	src := doc.Source.Metadata
	stream := trialStream(family)
	var c trialConfig
	if doc.Descriptor.Name != "syft" || doc.Descriptor.Version != "1.57.2" || doc.Schema.Version != "16.1.13" ||
		stream == "" || doc.Distro.ID != family || (doc.Distro.Version != stream && !strings.HasPrefix(doc.Distro.Version, stream+".")) ||
		doc.Source.Type != "image" || src.OS != "linux" || src.Arch != "amd64" || src.ImageID != m.Config.Digest ||
		src.ManifestID != s.Manifest || !bytes.Equal(src.Manifest, manifest) || int64(len(src.Config)) != m.Config.Size ||
		digest(src.Config) != s.ImageID || json.Unmarshal(src.Config, &c) != nil || !c.matches(s, len(m.Layers)) ||
		len(doc.Artifacts) != s.Packages || len(doc.Artifacts) > 10000 {
		return nil, nil
	}
	rows := trialInventory{}
	for _, a := range doc.Artifacts {
		if a.Name == "" || a.Type == "" || strings.Contains(a.Type, ":") || a.Version == "" {
			return nil, nil
		}
		var licenses []string
		for _, lic := range a.Licenses {
			if lic == nil {
				return nil, nil
			}
			delete(lic, "locations")
			b, err := json.Marshal(lic, json.Deterministic(true))
			if err != nil {
				return nil, nil
			}
			licenses = append(licenses, string(b))
		}
		slices.Sort(licenses)
		rows[inventoryKey{a.Type + ":" + a.Name, a.Version, digest([]byte(strings.Join(licenses, "\n")))}]++
	}
	return rows, &c
}

func approvedDelta(before, after trialInventory, delta map[string][]string) bool {
	// Only a single unambiguous instance of each requested change is allowed.
	if len(before) == 0 || len(after) == 0 || len(delta) == 0 {
		return false
	}
	want := maps.Clone(before)
	seen := map[string]bool{}
	for k, n := range before {
		pair, ok := delta[k.Package]
		if !ok {
			continue
		}
		if len(pair) != 2 || n != 1 || seen[k.Package] || k.Version != pair[0] || pair[0] == pair[1] {
			return false
		}
		seen[k.Package] = true
		delete(want, k)
		k.Version = pair[1]
		want[k] = 1
	}
	return len(seen) == len(delta) && maps.Equal(want, after)
}
