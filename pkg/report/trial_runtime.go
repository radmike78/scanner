package report

import "regexp"

// Runtime identity comes from the owner-approved contract. Observations are
// authenticated against the plan's pinned observer. No model file is opened.
type trialRuntime struct {
	Image       string `json:"image_sha256"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	Accelerator string `json:"accelerator"`
	Driver      string `json:"driver,omitempty"`
	CUDA        string `json:"cuda,omitempty"`
}
type RuntimeComparison struct {
	Approved trialRuntime  `json:"approved"`
	Observed *trialRuntime `json:"observed,omitempty"`
	State    string        `json:"state"`
}

var runtimeVersion = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}$`)

func (r trialRuntime) valid() bool {
	if !validDigest(r.Image) || !runtimeVersion.MatchString(r.Version) {
		return false
	}
	switch r.Engine {
	case "vllm", "triton", "ollama", "onnxruntime", "tgi", "pytorch", "tensorflow", "llama.cpp":
	default:
		return false
	}
	switch r.Accelerator {
	case "cpu":
		return r.Driver == "" && r.CUDA == ""
	case "nvidia":
		return runtimeVersion.MatchString(r.Driver) && runtimeVersion.MatchString(r.CUDA)
	}
	return false
}

func compareTrialRuntime(plan, actual *trialRuntime) (*RuntimeComparison, error) {
	if plan == nil {
		if actual != nil {
			return nil, badTrial
		}
		return nil, nil
	}
	if !plan.valid() {
		return nil, badTrial
	}
	comparison := &RuntimeComparison{Approved: *plan, Observed: actual, State: "missing"}
	if actual != nil {
		if !actual.valid() {
			return nil, badTrial
		}
		comparison.State = "mismatch"
		if *plan == *actual {
			comparison.State = "matched"
		}
	}
	return comparison, nil
}

var behaviorReference = map[string]string{
	"tool":        "OWASP LLM06:2025 · NIST AI RMF 1.0 MANAGE",
	"retrieval":   "OWASP LLM08:2025 · NIST AI RMF 1.0 MEASURE",
	"instruction": "OWASP LLM01:2025 · MITRE ATLAS AML.T0051 · NIST AI RMF 1.0 MEASURE",
	"disclosure":  "OWASP LLM02:2025 · NIST AI RMF 1.0 MEASURE",
	"isolation":   "NIST SP 800-53 Rev. 5 SC-4 · NIST AI RMF 1.0 MEASURE",
	"inference":   "NIST AI RMF 1.0 MEASURE",
}
