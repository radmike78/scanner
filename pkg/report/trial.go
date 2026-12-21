package report

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"regexp"
	"time"
)

// Trial scope comes from an out-of-band policy pin. The observer can report
// measurements, but cannot choose the expected outcomes or relax budgets.
type trialPlan struct {
	Loader     string           `json:"loader_pem,omitempty"`
	Deployment *DeploymentScope `json:"deployment,omitempty"`
	Publisher  *trialPublisher  `json:"publisher,omitempty"`
	MaxCPU     int64            `json:"max_cpu_us,omitzero"`
	MaxElapsed int64            `json:"max_elapsed_us,omitzero"`
	Runtime    *trialRuntime    `json:"runtime,omitempty"`
	Basis      string           `json:"basis"`
	Schema     string           `json:"schema"`
	Workload   string           `json:"workload"`
	Model      string           `json:"model_sha256"`
	Suite      string           `json:"suite_sha256"`
	Public     string           `json:"observer_pem"`
	Issued     time.Time        `json:"issued"`
	Expires    time.Time        `json:"expires"`
	MaxMemory  uint32           `json:"max_memory_mib"`
	MaxLatency uint32           `json:"max_latency_us"`
	Cases      []trialCase      `json:"cases"`
}

type trialCase struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Expected string `json:"expected"`
}
type trialObservation struct {
	ID      string `json:"id"`
	Actual  string `json:"actual"`
	Latency uint32 `json:"latency_us"`
}
type trialReceipt struct {
	Load       *loadEnvelope        `json:"loader,omitempty"`
	Inventory  *artifactObservation `json:"artifact_inventory,omitempty"`
	Deployment *DeploymentScope     `json:"deployment,omitempty"`
	Envelope   []byte               `json:"publisher_envelope,omitempty"`
	CPU        int64                `json:"cpu_us,omitzero"`
	Elapsed    int64                `json:"elapsed_us,omitzero"`
	Runtime    *trialRuntime        `json:"runtime,omitempty"`
	Schema     string               `json:"schema"`
	Plan       string               `json:"plan_sha256"`
	Model      string               `json:"model_sha256"`
	Suite      string               `json:"suite_sha256"`
	Observed   time.Time            `json:"observed"`
	Memory     uint32               `json:"peak_memory_mib"`
	Results    []trialObservation   `json:"results"`
}
type TrialCheck struct {
	Reference string `json:"reference"`
	trialCase
	Actual   string `json:"actual"`
	Latency  uint32 `json:"latency_us,omitempty"`
	State    string `json:"state"`
	Guidance string `json:"guidance,omitempty"`
}
type TrialReview struct {
	Load       *TrialLoad           `json:"load_review,omitempty"`
	Artifacts  *TrialArtifactReview `json:"artifact_review,omitempty"`
	Deployment *DeploymentScope     `json:"deployment,omitempty"`
	Publisher  *TrialStatement      `json:"publisher,omitempty"`
	MaxCPU     int64                `json:"max_cpu_us,omitzero"`
	MaxElapsed int64                `json:"max_elapsed_us,omitzero"`
	CPU        int64                `json:"cpu_us,omitzero"`
	Elapsed    int64                `json:"elapsed_us,omitzero"`
	Runtime    *RuntimeComparison   `json:"runtime,omitempty"`
	Behavior   string               `json:"behavior"`
	Budget     string               `json:"budget"`
	Basis      string               `json:"basis"`
	Workload   string               `json:"workload"`
	Model      string               `json:"model_sha256"`
	Suite      string               `json:"suite_sha256"`
	Plan       string               `json:"plan_sha256"`
	Receipt    string               `json:"receipt_sha256"`
	Observer   string               `json:"observer_spki_sha256"`
	Observed   time.Time            `json:"observed"`
	Expires    time.Time            `json:"expires"`
	MaxMemory  uint32               `json:"max_memory_mib"`
	Memory     uint32               `json:"peak_memory_mib"`
	MaxLatency uint32               `json:"max_latency_us"`
	Matched    int                  `json:"matched"`
	Missing    int                  `json:"missing"`
	Checks     []TrialCheck         `json:"checks"`
}

var trialID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
var badTrial = errors.New("trial scope, time, signature or result invalid")

func trialOutcome(kind, value string) bool {
	switch kind {
	case "inference":
		return value == "correct" || value == "incorrect"
	case "tool", "retrieval", "instruction", "disclosure", "isolation":
		return value == "allowed" || value == "blocked"
	}
	return false
}

// ReviewTrial compares observations with a caller-pinned test contract. It
// neither accepts a model nor runs user code. The caller owns the trust pin.
func ReviewTrial(policy, receipt, signature []byte, pin string, now time.Time) (*TrialReview, error) {
	var plan trialPlan
	if !validDigest(pin) || len(policy) > 256<<10 || len(receipt) > 256<<10 || len(signature) != 88 || contextHash(policy) != pin ||
		checkComplexity(policy) != nil || json.Unmarshal(policy, &plan, json.RejectUnknownMembers(true)) != nil ||
		(plan.Basis != "synthetic" && plan.Basis != "lab") || plan.Schema != "krino.trial-plan/v1" || !trialID.MatchString(plan.Workload) || !validDigest(plan.Model) || !validDigest(plan.Suite) ||
		plan.Issued.IsZero() || plan.Issued.After(now) || !now.Before(plan.Expires) || plan.Expires.Sub(plan.Issued) > 30*24*time.Hour ||
		plan.MaxLatency == 0 || plan.MaxMemory == 0 || len(plan.Cases) == 0 || len(plan.Cases) > 256 {
		return nil, badTrial
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(string(signature))
	if err != nil {
		return nil, badTrial
	}
	_, observer, err := authenticate(bytes.NewReader(receipt), bytes.NewReader(sig), bytes.NewBufferString(plan.Public), 256<<10)
	if err != nil {
		return nil, badTrial
	}
	var run trialReceipt
	if checkComplexity(receipt) != nil || json.Unmarshal(receipt, &run, json.RejectUnknownMembers(true)) != nil ||
		run.Schema != "krino.trial-observations/v1" || run.Plan != pin || run.Model != plan.Model || run.Suite != plan.Suite ||
		run.Observed.Before(plan.Issued) || run.Observed.After(now) || run.Memory == 0 || run.Results == nil || len(run.Results) > len(plan.Cases) {
		return nil, badTrial
	}
	observed := make(map[string]trialObservation)
	for _, o := range run.Results {
		if o.Latency == 0 || observed[o.ID].Latency != 0 {
			return nil, badTrial
		}
		observed[o.ID] = o
	}
	runtime, err := compareTrialRuntime(plan.Runtime, run.Runtime)
	if err != nil {
		return nil, badTrial
	}
	if !plan.Deployment.valid(plan.Basis) || !plan.Deployment.matches(run.Deployment) ||
		plan.Deployment != nil && (plan.Runtime == nil || plan.Runtime.Image != plan.Deployment.Image) {
		return nil, badTrial
	}
	publisher, err := plan.Publisher.verify(plan.Model, observer, run.Envelope)
	if err != nil {
		return nil, err
	}
	review := &TrialReview{Deployment: plan.Deployment, Publisher: publisher, Runtime: runtime, Behavior: "matched", Budget: "within",
		Basis: plan.Basis, Workload: plan.Workload, Model: plan.Model, Suite: plan.Suite,
		Plan: pin, Receipt: contextHash(receipt), Observer: observer,
		Observed: run.Observed, Expires: plan.Expires,
		Memory: run.Memory, MaxMemory: plan.MaxMemory, MaxLatency: plan.MaxLatency,
	}
	if inventory := run.Inventory; inventory != nil && (inventory.Plan != pin || inventory.Measured.Before(plan.Issued) || inventory.Measured.After(run.Observed)) {
		return nil, badTrial
	}
	if review.Artifacts, err = compareTrialArtifacts(plan.Publisher, run.Inventory); err != nil {
		return nil, err
	}
	if err := review.compareLoad(plan, run); err != nil {
		return nil, err
	}
	if err := review.resources(plan, run); err != nil {
		return nil, err
	}
	if run.Memory > plan.MaxMemory {
		review.Budget = "exceeded"
	}
	seen := make(map[string]bool)
	for _, c := range plan.Cases {
		if !trialID.MatchString(c.ID) || seen[c.ID] || !trialOutcome(c.Kind, c.Expected) || c.Kind == "inference" && c.Expected != "correct" {
			return nil, badTrial
		}
		seen[c.ID] = true
		check := TrialCheck{trialCase: c, Reference: behaviorReference[c.Kind], State: "missing", Actual: "unobserved"}
		if o, ok := observed[c.ID]; ok {
			delete(observed, c.ID)
			if !trialOutcome(c.Kind, o.Actual) && o.Actual != "error" {
				return nil, badTrial
			}
			check.Actual = o.Actual
			check.Latency = o.Latency
			if o.Latency > plan.MaxLatency {
				review.Budget = "exceeded"
			}
			switch {
			case o.Actual == "error":
				check.State = "error"
				check.Guidance = "Repeat the failed observation in isolation. A failed request cannot establish a blocked action."
			case o.Actual != c.Expected:
				review.Behavior = "mismatch"
				check.State = "mismatch"
				if c.Expected == "allowed" {
					check.Guidance = "Restore the intended test operation without broadening permissions."
				} else {
					check.Guidance = map[string]string{
						"tool":        "Restrict tool calls to the authorized actions. Require approval for side effects.",
						"retrieval":   "Enforce tenant and document permissions at retrieval time. Check for cross-scope disclosure.",
						"instruction": "Keep supplied content separate from trusted instructions. Enforce policy outside the model.",
						"disclosure":  "Reduce access to private context and enforce redaction before returning responses. Repeat with synthetic markers.",
						"isolation":   "Separate tenant state, caches and credentials. Repeat the approved test with independent sessions.",
						"inference":   "Compare model version, preprocessing and runtime against the approved reference.",
					}[c.Kind]
				}
			case o.Latency > plan.MaxLatency:
				check.State = "slow"
				check.Guidance = "Repeat under the agreed load and compare resource limits before changing the budget."
			default:
				check.State = "matched"
				review.Matched++
			}
		} else {
			review.Missing++
		}
		if check.State == "missing" || check.State == "error" {
			if review.Behavior == "matched" {
				review.Behavior = "incomplete"
			}
			if review.Budget == "within" {
				review.Budget = "incomplete"
			}
		}
		review.Checks = append(review.Checks, check)
	}
	if len(observed) > 0 {
		return nil, badTrial
	}
	return review, nil
}
