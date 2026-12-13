package report

import (
	"encoding/json/v2"
	"errors"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/ingest"
)

// The existing single-file readers intentionally allow reports without an
// image identity. The multi-source exchange requires a stricter binding.
func sameManifest(id, digest string, repos []string) bool {
	if digest == "" && len(repos) == 0 || digest != "" && digest != id {
		return false
	}
	for _, s := range repos {
		name, d, ok := strings.Cut(s, "@")
		if !ok || name == "" || d != id {
			return false
		}
	}
	return true
}

func trivyImage(id string, raw []byte) bool {
	var doc struct {
		ArtifactType string `json:"ArtifactType"`
		Metadata     struct {
			RepoDigests []string `json:"RepoDigests"`
		} `json:"Metadata"`
		Results []struct {
			Type     string `json:"Type"`
			Class    string `json:"Class"`
			Packages []struct {
				Name    string `json:"Name"`
				Version string `json:"Version"`
			} `json:"Packages"`
			Vulnerabilities []struct{} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.ArtifactType != "container_image" || len(doc.Results) == 0 || !sameManifest(id, "", doc.Metadata.RepoDigests) {
		return false
	}
	for _, res := range doc.Results {
		for _, p := range res.Packages {
			if !label(p.Name) || !label(p.Version) {
				return false
			}
		}
		if (res.Class != "os-pkgs" && res.Class != "lang-pkgs") || !label(res.Type) || (res.Vulnerabilities == nil && len(res.Packages) == 0) {
			return false
		}
	}
	return true
}

var exactCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func grypeImage(id string, raw []byte) bool {
	type advisory struct {
		ID string `json:"id"`
	}
	var doc struct {
		Descriptor struct {
			Name string `json:"name"`
		} `json:"descriptor"`
		Source struct {
			Type   string `json:"type"`
			Target struct {
				ManifestDigest string   `json:"manifestDigest"`
				RepoDigests    []string `json:"repoDigests"`
			} `json:"target"`
		} `json:"source"`
		Matches []struct {
			Vulnerability struct {
				ID  string `json:"id"`
				Fix struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Related []advisory `json:"relatedVulnerabilities"`
		} `json:"matches"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Descriptor.Name != "grype" || doc.Source.Type != "image" || !sameManifest(id, doc.Source.Target.ManifestDigest, doc.Source.Target.RepoDigests) {
		return false
	}
	aliases := map[string]string{}
	for _, m := range doc.Matches {
		// The common reader selects one fix. Never hide an alternative or
		// silently choose one of several possible CVE identities.
		if len(m.Vulnerability.Fix.Versions) > 1 {
			return false
		}
		cve := ""
		for _, a := range append(m.Related, advisory{m.Vulnerability.ID}) {
			if strings.HasPrefix(a.ID, "CVE-") {
				if !exactCVE.MatchString(a.ID) || (cve != "" && cve != a.ID) {
					return false
				}
				cve = a.ID
			}
		}
		if previous, ok := aliases[m.Vulnerability.ID]; ok && previous != cve {
			return false
		}
		aliases[m.Vulnerability.ID] = cve
	}
	return true
}

func (idx componentIndex) vendor(id string, src resultRun) ([]Observation, error) {
	if (src.Engine == "trivy" && !trivyImage(id, src.Report)) || (src.Engine == "grype" && !grypeImage(id, src.Report)) {
		return nil, errors.New("incompatible image evidence, ambiguous values or manifest mismatch")
	}
	r, err := ingest.Parse(src.Report, &asset.Asset{ID: id, Source: asset.Source{Digest: id}})
	if err != nil || r.Engine != src.Engine || r.Unmapped != 0 || len(r.Warnings) != 0 || (r.Version != "" && r.Version != src.Version) {
		return nil, errors.New("invalid report, conflicting engine version or unmapped evidence")
	}
	out := make([]Observation, 0, len(r.Findings))
	for _, f := range r.Findings {
		p := f.Package
		if p == nil {
			return nil, errors.New("missing reported component")
		}
		c, ok := idx.byCoord[coordinate{p.Type, p.Name, p.Version}]
		if !ok {
			return nil, errors.New("unmapped package identity")
		}
		o := Observation{Component: c.ID, Installed: c.Version, Advisory: f.ID, SourceAdvisory: f.ID, Severity: string(f.Severity)}
		if r.Engine == "grype" && strings.HasPrefix(f.ID, "GHSA-") && exactCVE.MatchString(f.RuleID) {
			o.Advisory = f.RuleID
		}
		if f.FixState == finding.FixStateFixed {
			o.Proposal = proposed(c, f.FixedVersion)
		}
		out = append(out, o)
	}
	return out, nil
}
