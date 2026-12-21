package report

import (
	"path"
	"slices"
	"strings"
	"time"
)

// Roles and byte lengths come from the approved plan. Publisher DSSE
// subjects cover the complete set of names and digests. Neither the model
// operator nor a browser can add subjects on behalf of the publisher.
type trialArtifact struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"bytes"`
}

type artifactReading struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"bytes"`
}

type artifactObservation struct {
	Plan     string            `json:"plan_sha256"`
	Measured time.Time         `json:"measured"`
	Complete bool              `json:"complete"`
	Unlisted *int              `json:"unlisted"`
	Files    []artifactReading `json:"files"`
}

type trialArtifactCheck struct {
	trialArtifact
	Observed *artifactReading `json:"observed,omitempty"`
	State    string           `json:"state"`
	Risk     string           `json:"risk,omitempty"`
	Action   string           `json:"action,omitempty"`
}

type TrialArtifactReview struct {
	Measured  time.Time            `json:"measured,omitzero"`
	State     string               `json:"state"`
	Complete  bool                 `json:"complete"`
	Unlisted  *int                 `json:"unlisted"`
	Matched   int                  `json:"matched"`
	Missing   int                  `json:"missing"`
	Changed   int                  `json:"changed"`
	Caution   int                  `json:"caution"`
	Files     []trialArtifactCheck `json:"files"`
	Next      string               `json:"next"`
	Reference string               `json:"reference"`
}

func (p *trialPublisher) subjects(model string) (map[string]string, error) {
	if p.Artifacts == nil {
		return map[string]string{p.Name: model}, nil
	}
	if len(p.Artifacts) == 0 || len(p.Artifacts) > 64 {
		return nil, badTrial
	}
	expected := make(map[string]string)
	seen := make(map[string]bool)
	var total int64
	for _, a := range p.Artifacts {
		name := strings.ToLower(a.Name)
		if !trialID.MatchString(a.Name) || strings.Contains(name, "..") || strings.HasSuffix(name, ".") ||
			seen[name] || !validDigest(a.SHA256) || a.Size < 1 || a.Size > MaxModelBytes-total ||
			!slices.Contains([]string{"model", "index", "shard", "adapter", "tokenizer", "configuration", "retrieval"}, a.Role) ||
			(a.Role == "model") != (a.Name == p.Name) {
			return nil, badTrial
		}
		total += a.Size
		seen[name] = true
		expected[a.Name] = a.SHA256
	}
	if expected[p.Name] != model {
		return nil, badTrial
	}
	return expected, nil
}

func (a *trialArtifactCheck) guidance() {
	switch strings.ToLower(path.Ext(a.Name)) {
	case ".pkl", ".pickle", ".pt", ".pth", ".joblib", ".ckpt", ".dill":
		a.Risk = "This file extension can indicate an object loader that runs code, even if the file is signed."
		a.Action = "Keep the artifact inert. Request a reviewed data-only build and compare outputs in isolation."
	case ".bin", ".npy", ".npz":
		a.Risk = "The file name cannot establish whether loading object data is required."
		a.Action = "Require a reviewed loader with object deserialization disabled before testing."
	case ".json", ".txt", ".safetensors", ".onnx", ".gguf", ".model", ".vocab", ".protobuf", ".pb", ".tiktoken":
		// A recognized file name is not evidence of file contents or safety.
	default:
		a.Risk = "The loader and artifact format are unknown."
		a.Action = "Review the format and loader in isolation before admitting this file."
	}
	if a.State == "matched" {
		return
	}
	switch a.Role {
	case "tokenizer", "configuration":
		a.Risk += " Changed input handling or settings can alter how the service interprets requests."
	case "retrieval", "index":
		a.Risk += " A different index could return unintended records or route lookups to the wrong data."
	case "adapter":
		a.Risk += " A different adapter could alter the model’s responses despite unchanged base weights."
	default:
		a.Risk += " A missing or different file could prevent startup or change application output."
	}
	a.Risk = strings.TrimSpace(a.Risk)
	a.Action = strings.TrimSpace("Hold this release. Restore the approved " + a.Role + " with its matching files and test the full set again. " + a.Action)
}

// Reject malformed observations. Missing measurements, unlisted files and
// changed bytes remain visible even if inference outputs were as expected.
func compareTrialArtifacts(p *trialPublisher, obs *artifactObservation) (*TrialArtifactReview, error) {
	if p == nil || p.Artifacts == nil {
		if obs != nil {
			return nil, badTrial
		}
		return nil, nil
	}
	r := &TrialArtifactReview{State: "matched", Reference: "OWASP LLM03:2025 · NIST AI RMF 1.0"}
	items := map[string]artifactReading{}
	if obs != nil {
		if obs.Files == nil || len(obs.Files) > len(p.Artifacts) || obs.Unlisted == nil || *obs.Unlisted < 0 || *obs.Unlisted > 4096 {
			return nil, badTrial
		}
		r.Measured = obs.Measured
		r.Complete = obs.Complete
		r.Unlisted = obs.Unlisted
		var total int64
		for _, f := range obs.Files {
			if !validDigest(f.SHA256) || items[f.Name].Size != 0 || f.Size < 1 || f.Size > MaxModelBytes-total {
				return nil, badTrial
			}
			total += f.Size
			items[f.Name] = f
		}
	}
	for _, a := range p.Artifacts {
		check := trialArtifactCheck{trialArtifact: a}
		if f, found := items[a.Name]; found {
			check.Observed = &f
			delete(items, a.Name)
			if f.Size != a.Size || f.SHA256 != a.SHA256 {
				check.State = "changed"
				r.Changed++
			} else {
				check.State = "matched"
				r.Matched++
			}
		} else {
			check.State = "missing"
			r.Missing++
		}
		check.guidance()
		if check.State == "matched" && check.Risk != "" {
			r.Caution++
		}
		r.Files = append(r.Files, check)
	}
	if len(items) > 0 {
		return nil, badTrial
	}
	switch {
	case r.Changed > 0 || r.Unlisted != nil && *r.Unlisted > 0:
		r.State = "mismatch"
		r.Next = "Hold the candidate. Isolate unexpected files, restore the prior approved bundle and repeat the signed inventory before a new trial."
	case !r.Complete || r.Missing > 0:
		r.State = "incomplete"
		r.Next = "Collect the entire authorized artifact directory again. Missing evidence cannot establish a match."
	case r.Caution > 0:
		r.State = "review"
		r.Next = "File fingerprints match. Review the flagged loader risks before any use."
	default:
		r.Next = "Confirm the running service used this exact set. Matching files do not prove safe loading or model behavior."
	}
	return r, nil
}
