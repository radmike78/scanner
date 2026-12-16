package report

import (
	"encoding/json/v2"
	"net/url"
	"strings"

	"github.com/radmike78/scanner/pkg/ingest"
)

// Accept only flat, versioned PURL packages and a SHA-256 identified root.
// An image config digest, tag, filename or document namespace is not a
// substitute for the operator's platform manifest digest.
func readSBOM(format string, b []byte, id string) ([]component, error) {
	var items []component
	add := func(ref, name, version, purl string) error {
		base, _, _ := strings.Cut(purl, "?")
		kind, tail, ok := strings.Cut(strings.TrimPrefix(base, "pkg:"), "/")
		if !ok || !strings.HasPrefix(purl, "pkg:") || !engineName.MatchString(kind) || strings.Contains(purl, "#") {
			return invalidExternal
		}
		path, raw, ok := strings.Cut(tail, "@")
		n, err := url.PathUnescape(path[strings.LastIndex(path, "/")+1:])
		ver, e := url.PathUnescape(raw)
		if !ok || err != nil || e != nil || ver != version || n != name || strings.Contains(raw, "@") {
			return invalidExternal
		}
		if ref == "" {
			ref = purl
		}
		items = append(items, component{ID: ref, Name: name, Version: version, Type: ingest.PackageType(kind)})
		return nil
	}
	hashes := 0
	check := func(value string) error {
		hashes++
		if hashes != 1 || "sha256:"+strings.ToLower(value) != id {
			return invalidExternal
		}
		return nil
	}
	if format == "cyclonedx" {
		type part struct {
			ID       string     `json:"bom-ref"`
			Type     string     `json:"type"`
			Name     string     `json:"name"`
			Version  string     `json:"version"`
			PURL     string     `json:"purl"`
			Children []struct{} `json:"components"`
			Hashes   []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
		}
		var bom struct {
			Format   string `json:"bomFormat"`
			Spec     string `json:"specVersion"`
			Metadata struct {
				Root part `json:"component"`
			} `json:"metadata"`
			Components      []part     `json:"components"`
			Vulnerabilities []struct{} `json:"vulnerabilities"`
		}
		if json.Unmarshal(b, &bom) != nil || bom.Format != "CycloneDX" || (bom.Spec != "1.4" && bom.Spec != "1.5" && bom.Spec != "1.6") || bom.Metadata.Root.Type != "container" || len(bom.Metadata.Root.Children) > 0 || len(bom.Vulnerabilities) > 0 {
			return nil, invalidExternal
		}
		for _, h := range bom.Metadata.Root.Hashes {
			if h.Alg == "SHA-256" && check(h.Content) != nil {
				return nil, invalidExternal
			}
		}
		for _, p := range bom.Components {
			if len(p.Children) > 0 || p.ID != "" && p.ID == bom.Metadata.Root.ID || add(p.ID, p.Name, p.Version, p.PURL) != nil {
				return nil, invalidExternal
			}
		}
	} else {
		var bom struct {
			Spec     string   `json:"spdxVersion"`
			Roots    []string `json:"documentDescribes"`
			Packages []struct {
				ID      string `json:"SPDXID"`
				Name    string `json:"name"`
				Version string `json:"versionInfo"`
				Hashes  []struct {
					Alg   string `json:"algorithm"`
					Value string `json:"checksumValue"`
				} `json:"checksums"`
				Refs []struct {
					Type  string `json:"referenceType"`
					Value string `json:"referenceLocator"`
				} `json:"externalRefs"`
			} `json:"packages"`
		}
		if json.Unmarshal(b, &bom) != nil || (bom.Spec != "SPDX-2.2" && bom.Spec != "SPDX-2.3") || len(bom.Roots) != 1 {
			return nil, invalidExternal
		}
		seen := map[string]bool{}
		for _, p := range bom.Packages {
			if !strings.HasPrefix(p.ID, "SPDXRef-") || seen[p.ID] {
				return nil, invalidExternal
			}
			seen[p.ID] = true
			if p.ID == bom.Roots[0] {
				for _, h := range p.Hashes {
					if h.Alg == "SHA256" && check(h.Value) != nil {
						return nil, invalidExternal
					}
				}
				continue
			}
			purl := ""
			for _, r := range p.Refs {
				if r.Type == "purl" {
					if purl != "" || r.Value == "" {
						return nil, invalidExternal
					}
					purl = r.Value
				}
			}
			if add(p.ID, p.Name, p.Version, purl) != nil {
				return nil, invalidExternal
			}
		}
	}
	if hashes != 1 || len(items) == 0 || len(items) > maxObservations {
		return nil, invalidExternal
	}
	if _, err := indexComponents(items); err != nil {
		return nil, err
	}
	return items, nil
}
