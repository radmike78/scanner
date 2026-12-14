package report

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
)

type accelerator struct {
	Model  string `json:"model"`
	Driver string `json:"driver"`
	CUDA   string `json:"cuda"`
}
type inferenceExport struct {
	Export       *gpuExport     `json:"gpu_export,omitempty"`
	Accelerators []accelerator  `json:"accelerators"`
	SBOM         jsontext.Value `json:"cyclonedx,omitempty"`
	Models       []struct {
		Name      string         `json:"name"`
		Format    string         `json:"format"`
		Digest    string         `json:"sha256"`
		Statement jsontext.Value `json:"statement,omitempty"`
	} `json:"models"`
	Public         *bool `json:"public,omitempty"`
	TLS            *bool `json:"tls,omitempty"`
	Authentication *bool `json:"authentication,omitempty"`
}
type InferenceInventory struct {
	Toolkit      string        `json:"cuda_toolkit,omitempty"`
	Devices      []accelerator `json:"accelerators"`
	Dependencies *int          `json:"dependencies,omitempty"`
	TLS          *bool         `json:"tls,omitempty"`
}

func (e *inferenceExport) project() (*AIEvidence, bool) {
	i := &InferenceInventory{Devices: e.Accelerators, TLS: e.TLS}
	if e.Export != nil {
		if e.Accelerators != nil {
			return nil, false
		}
		var ok bool
		i.Devices, i.Toolkit, ok = e.Export.devices()
		if !ok {
			return nil, false
		}
	}
	result := &AIEvidence{Public: e.Public, Authentication: e.Authentication, Inventory: i}
	if len(i.Devices) > 64 || len(e.Models) > 128 || len(i.Devices)+len(e.Models) == 0 && e.SBOM == nil {
		return nil, false
	}
	if len(i.Devices) > 0 {
		d := i.Devices[0]
		result.GPU, result.Driver, result.CUDA = d.Model, d.Driver, d.CUDA
	}
	if e.SBOM != nil {
		var bom struct {
			Format     string `json:"bomFormat"`
			Version    string `json:"specVersion"`
			Components []struct {
				Reference string `json:"bom-ref"`
				Name      string `json:"name"`
				Version   string `json:"version"`
			} `json:"components"`
		}
		if json.Unmarshal(e.SBOM, &bom) != nil || bom.Format != "CycloneDX" || !slices.Contains([]string{"1.4", "1.5", "1.6", "1.7"}, bom.Version) || bom.Components == nil || len(bom.Components) > 10000 {
			return nil, false
		}
		seen := map[string]bool{}
		for _, c := range bom.Components {
			if !label(c.Reference) || seen[c.Reference] || !label(c.Name) || !label(c.Version) {
				return nil, false
			}
			seen[c.Reference] = true
		}
		n := len(seen)
		i.Dependencies = &n
	}
	for _, m := range e.Models {
		if !validDigest(m.Digest) {
			return nil, false
		}
		model := ModelEvidence{Name: m.Name, Format: m.Format, Digest: m.Digest}
		if m.Statement != nil {
			var stmt struct {
				Type          string                    `json:"_type"`
				PredicateType string                    `json:"predicateType"`
				Predicate     map[string]jsontext.Value `json:"predicate"`
				Subject       []struct {
					Name   string `json:"name"`
					Digest struct {
						Hash string `json:"sha256"`
					} `json:"digest"`
				} `json:"subject"`
			}
			if json.Unmarshal(m.Statement, &stmt) != nil || stmt.Type != "https://in-toto.io/Statement/v1" || stmt.PredicateType != "https://slsa.dev/provenance/v1" || len(stmt.Predicate) == 0 || len(stmt.Subject) != 1 || stmt.Subject[0].Name != m.Name || stmt.Subject[0].Digest.Hash != m.Digest {
				return nil, false
			}
			model.Provenance = fmt.Sprintf("%x", sha256.Sum256(m.Statement))
		}
		result.Models = append(result.Models, model)
	}
	return result, true
}

func (a *assessment) inference(e *AIEvidence) bool {
	i := e.Inventory
	if i == nil {
		return true
	}
	if !validDigest(a.workload.Posture.Collection) || len(i.Devices) > 64 {
		return false
	}
	if i.Toolkit != "" {
		if len(i.Devices) == 0 || len(i.Toolkit) > 64 || !dottedVersion.MatchString(i.Toolkit) {
			return false
		}
		a.add("CUDA toolkit", "reported", i.Toolkit, "Verify the loaded CUDA runtime separately. Installed toolkit metadata cannot establish what the service uses.")
	}
	for n, d := range i.Devices {
		if !label(d.Model) || !optionalLabel(d.Driver) || !optionalLabel(d.CUDA) {
			return false
		}
		state := "reported"
		if d.Driver == "" || d.CUDA == "" {
			state = "missing"
		}
		a.add(fmt.Sprintf("GPU %d", n+1), state, d.Model+" · driver "+supplied(d.Driver)+" · CUDA "+supplied(d.CUDA), "Confirm driver compatibility and the installed CUDA runtime on this device.")
	}
	state, detail := "missing", "No top-level components supplied"
	if i.Dependencies != nil {
		n := *i.Dependencies
		if n < 0 || n > 10000 {
			return false
		}
		if n > 0 {
			state, detail = "reported", fmt.Sprintf("%d top-level versioned components", n)
		}
	}
	a.add("Inference dependencies", state, detail, "Review the retained CycloneDX inventory and match it against vendor advisories.")
	state, detail = "missing", "Unknown"
	if i.TLS != nil {
		state, detail = "review", "Reported disabled"
		if *i.TLS {
			state, detail = "reported", "Reported enabled"
		}
	}
	a.add("Inference transport", state, detail, "Validate the serving certificate and require encrypted transport.")
	return true
}
