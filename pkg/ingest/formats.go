package ingest

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// trivy reads Trivy's JSON report (SchemaVersion 2).
func trivy(raw []byte, a *asset.Asset) (*Report, error) {
	var doc struct {
		Trivy struct {
			Version string `json:"Version"`
		} `json:"Trivy"`
		ArtifactName string `json:"ArtifactName"`
		Metadata     struct {
			RepoDigests []string `json:"RepoDigests"`
		} `json:"Metadata"`
		Results []struct {
			Target          string `json:"Target"`
			Class           string `json:"Class"`
			Type            string `json:"Type"`
			Vulnerabilities []struct {
				VulnerabilityID  string   `json:"VulnerabilityID"`
				PkgName          string   `json:"PkgName"`
				InstalledVersion string   `json:"InstalledVersion"`
				FixedVersion     string   `json:"FixedVersion"`
				Status           string   `json:"Status"`
				Severity         string   `json:"Severity"`
				Title            string   `json:"Title"`
				CweIDs           []string `json:"CweIDs"`
				PkgIdentifier    struct {
					PURL string `json:"PURL"`
				} `json:"PkgIdentifier"`
				DataSource struct {
					ID string `json:"ID"`
				} `json:"DataSource"`
				CVSS map[string]struct {
					V3Vector string  `json:"V3Vector"`
					V3Score  float64 `json:"V3Score"`
				} `json:"CVSS"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode Trivy report: %w", err)
	}
	r := &Report{Engine: "trivy", Version: doc.Trivy.Version, Format: "trivy-json", Digest: digestOf(doc.Metadata.RepoDigests)}
	idx := newIndex(a)
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" {
				return nil, fmt.Errorf("missing advisory identity")
			}
			if v.PkgName == "" {
				r.Unmapped++
				continue
			}
			ref, _ := idx.ref(a, res.Type, v.PkgName, v.InstalledVersion, v.PkgIdentifier.PURL)
			f := finding.Finding{
				ID: v.VulnerabilityID, Category: finding.CategoryVulnerability,
				RuleID: preferCVE(v.VulnerabilityID), Title: v.Title, Asset: a.ID, Package: ref,
				Severity: severity(v.Severity), FixedVersion: v.FixedVersion,
				Feed: feedFor(v.DataSource.ID), Weaknesses: v.CweIDs,
			}
			f.FixState = fixState(v.Status, v.FixedVersion)
			// Prefer the vendor's vector, then NVD's.
			for _, src := range []string{res.Type, "redhat", "nvd", "ghsa"} {
				if c, ok := v.CVSS[src]; ok && c.V3Vector != "" {
					f.Threat.CVSSVector, f.Threat.CVSSBase = c.V3Vector, c.V3Score
					break
				}
			}
			r.Findings = append(r.Findings, f)
		}
	}
	return r, nil
}

// grype reads Grype's JSON report.
func grype(raw []byte, a *asset.Asset) (*Report, error) {
	var doc struct {
		Descriptor struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"descriptor"`
		Source struct {
			Type   string         `json:"type"`
			Target jsontext.Value `json:"target"`
		} `json:"source"`
		Matches []struct {
			Vulnerability struct {
				ID          string `json:"id"`
				Namespace   string `json:"namespace"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
				Fix         struct {
					Versions []string `json:"versions"`
					State    string   `json:"state"`
				} `json:"fix"`
				CVSS []struct {
					Vector string `json:"vector"`
				} `json:"cvss"`
			} `json:"vulnerability"`
			RelatedVulnerabilities []struct {
				ID   string `json:"id"`
				CVSS []struct {
					Vector string `json:"vector"`
				} `json:"cvss"`
			} `json:"relatedVulnerabilities"`
			MatchDetails []struct {
				Type    string `json:"type"`
				Matcher string `json:"matcher"`
			} `json:"matchDetails"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Type    string `json:"type"`
				PURL    string `json:"purl"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode Grype report: %w", err)
	}
	r := &Report{Engine: "grype", Version: doc.Descriptor.Version, Format: "grype-json"}
	// Grype emits a path for sbom-file, but an object for an image.
	// A path is never an image identity. Do not open it or copy it to diagnostics.
	switch doc.Source.Target.Kind() {
	case 0:
	case '"':
		if doc.Source.Type != "sbom-file" || string(doc.Source.Target) == `""` {
			return nil, fmt.Errorf("invalid Grype file target")
		}
	case '{':
		var target struct {
			RepoDigests []string `json:"repoDigests"`
		}
		if doc.Source.Type == "sbom-file" || json.Unmarshal(doc.Source.Target, &target) != nil {
			return nil, fmt.Errorf("invalid Grype image target")
		}
		r.Digest = digestOf(target.RepoDigests)
	default:
		return nil, fmt.Errorf("unsupported Grype source target")
	}
	idx := newIndex(a)
	for _, m := range doc.Matches {
		v := m.Vulnerability
		if v.ID == "" {
			return nil, fmt.Errorf("missing advisory identity")
		}
		if m.Artifact.Name == "" {
			r.Unmapped++
			continue
		}
		var aliases []string
		for _, rv := range m.RelatedVulnerabilities {
			aliases = append(aliases, rv.ID)
		}
		ref, _ := idx.ref(a, m.Artifact.Type, m.Artifact.Name, m.Artifact.Version, m.Artifact.PURL)
		f := finding.Finding{
			ID: v.ID, Category: finding.CategoryVulnerability,
			RuleID: preferCVE(v.ID, aliases...), Asset: a.ID, Package: ref,
			Severity: severity(v.Severity), Description: v.Description,
			Feed: feedFor(v.Namespace),
		}
		if len(v.Fix.Versions) > 0 {
			f.FixedVersion = v.Fix.Versions[0]
		}
		f.FixState = fixState(v.Fix.State, f.FixedVersion)
		vectors := v.CVSS
		for _, rv := range m.RelatedVulnerabilities {
			vectors = append(vectors, rv.CVSS...)
		}
		for _, c := range vectors {
			if strings.HasPrefix(c.Vector, "CVSS:3") {
				f.Threat.CVSSVector, f.Threat.CVSSBase = c.Vector, vectorScore(c.Vector)
				break
			}
		}
		r.Findings = append(r.Findings, f)
	}
	return r, nil
}

var (
	trivyMsg = map[string]*regexp.Regexp{
		"pkg":   regexp.MustCompile(`(?m)^Package:\s*(\S+)`),
		"ver":   regexp.MustCompile(`(?m)^Installed Version:\s*(\S+)`),
		"fix":   regexp.MustCompile(`(?m)^Fixed Version:\s*(\S*)`),
		"sev":   regexp.MustCompile(`(?m)^Severity:\s*(\S+)`),
		"class": regexp.MustCompile(`(?m)^Type:\s*(\S+)`),
	}
	grypeMsg = regexp.MustCompile(`(?i)(\w+) vulnerability in (\S+) package:\s*([^,\s]+),\s*version\s+(\S+)`)
)

// sarif reads SARIF 2.1.0. SARIF has no standard place for the package, so
// the messages Trivy and Grype write are read; results without a package are
// counted as unmapped rather than guessed at.
func sarif(raw []byte, a *asset.Asset) (*Report, error) {
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Level string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode SARIF: %w", err)
	}
	if len(doc.Runs) == 0 {
		return nil, fmt.Errorf("missing SARIF run")
	}
	r := &Report{Format: "sarif"}
	idx := newIndex(a)
	for _, run := range doc.Runs {
		if run.Results == nil || strings.TrimSpace(run.Tool.Driver.Name) == "" {
			return nil, fmt.Errorf("missing SARIF results or producer")
		}
		if r.Engine == "" {
			r.Engine = strings.ToLower(strings.Fields(run.Tool.Driver.Name + " sarif")[0])
			r.Version = run.Tool.Driver.Version
		}
		for _, res := range run.Results {
			text := res.Message.Text
			var name, ver, fix, sev, typ string
			if m := trivyMsg["pkg"].FindStringSubmatch(text); m != nil {
				name = m[1]
				if m := trivyMsg["ver"].FindStringSubmatch(text); m != nil {
					ver = m[1]
				}
				if m := trivyMsg["fix"].FindStringSubmatch(text); m != nil {
					fix = m[1]
				}
				if m := trivyMsg["sev"].FindStringSubmatch(text); m != nil {
					sev = m[1]
				}
				typ = guessType(a)
			} else if m := grypeMsg.FindStringSubmatch(text); m != nil {
				sev, typ, name, ver = m[1], m[2], m[3], m[4]
			}
			if name == "" || ver == "" {
				r.Unmapped++
				continue
			}
			ref, _ := idx.ref(a, typ, name, ver, "")
			f := finding.Finding{
				ID: res.RuleID, Category: finding.CategoryVulnerability, RuleID: preferCVE(res.RuleID),
				Asset: a.ID, Package: ref, Severity: severity(sev), FixedVersion: fix,
			}
			f.FixState = fixState("", fix)
			r.Findings = append(r.Findings, f)
		}
	}
	if r.Engine == "" {
		r.Engine = "sarif"
	}
	return r, nil
}

// guessType is used only for Trivy SARIF, whose message omits the package
// type: an OS package on this distro is the overwhelmingly common case, and a
// language package will simply fail to meet Krino's key and be reported as a
// package Krino did not inventory, which is visible rather than wrong.
func guessType(a *asset.Asset) string {
	switch a.Platform.Distro {
	case "debian", "ubuntu":
		return "deb"
	case "alpine", "wolfi":
		return "apk"
	case "rhel", "centos", "rocky", "almalinux", "fedora", "amzn", "ol":
		return "rpm"
	}
	return ""
}

func fixState(status, fixed string) finding.FixState {
	switch strings.ToLower(strings.ReplaceAll(status, "-", "_")) {
	case "fixed":
		return finding.FixStateFixed
	case "not_fixed", "affected":
		return finding.FixStateNotFixed
	case "wont_fix", "will_not_fix":
		return finding.FixStateWontFix
	case "fix_deferred":
		return finding.FixStateDeferred
	case "under_investigation":
		return finding.FixStateUnderAnalysis
	}
	if fixed != "" {
		return finding.FixStateFixed
	}
	return finding.FixStateUnknown
}

func digestOf(repoDigests []string) string {
	for _, d := range repoDigests {
		if _, dg, ok := strings.Cut(d, "@"); ok {
			return dg
		}
	}
	return ""
}
