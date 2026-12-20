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
	Basis      string      `json:"basis"`
	Schema     string      `json:"schema"`
	Workload   string      `json:"workload"`
	Model      string      `json:"model_sha256"`
	Suite      string      `json:"suite_sha256"`
	Public     string      `json:"observer_pem"`
	Issued     time.Time   `json:"issued"`
	Expires    time.Time   `json:"expires"`
	MaxMemory  uint32      `json:"max_memory_mib"`
	MaxLatency uint32      `json:"max_latency_us"`
	Cases      []trialCase `json:"cases"`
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
	Schema   string             `json:"schema"`
	Plan     string             `json:"plan_sha256"`
	Model    string             `json:"model_sha256"`
	Suite    string             `json:"suite_sha256"`
	Observed time.Time          `json:"observed"`
	Memory   uint32             `json:"peak_memory_mib"`
	Results  []trialObservation `json:"results"`
}
type TrialCheck struct {
	trialCase
	Actual   string `json:"actual"`
	Latency  uint32 `json:"latency_us,omitempty"`
	State    string `json:"state"`
	Guidance string `json:"guidance,omitempty"`
}
type TrialReview struct {
	Basis      string       `json:"basis"`
	Workload   string       `json:"workload"`
	Model      string       `json:"model_sha256"`
	Suite      string       `json:"suite_sha256"`
	Plan       string       `json:"plan_sha256"`
	Receipt    string       `json:"receipt_sha256"`
	Observer   string       `json:"observer_spki_sha256"`
	Observed   time.Time    `json:"observed"`
	Expires    time.Time    `json:"expires"`
	MaxMemory  uint32       `json:"max_memory_mib"`
	Memory     uint32       `json:"peak_memory_mib"`
	MaxLatency uint32       `json:"max_latency_us"`
	Matched    int          `json:"matched"`
	Missing    int          `json:"missing"`
	Checks     []TrialCheck `json:"checks"`
}

var trialID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
var badTrial = errors.New("trial scope, time, signature or result invalid")

func trialOutcome(kind, value string) bool {
	switch kind {
	case "inference":
		return value == "correct" || value == "incorrect"
	case "tool", "retrieval", "instruction":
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
	review := &TrialReview{
		Basis: plan.Basis, Workload: plan.Workload, Model: plan.Model, Suite: plan.Suite,
		Plan: pin, Receipt: contextHash(receipt), Observer: observer,
		Observed: run.Observed, Expires: plan.Expires,
		Memory: run.Memory, MaxMemory: plan.MaxMemory, MaxLatency: plan.MaxLatency,
	}
	seen := make(map[string]bool)
	for _, c := range plan.Cases {
		if !trialID.MatchString(c.ID) || seen[c.ID] || !trialOutcome(c.Kind, c.Expected) || c.Kind == "inference" && c.Expected != "correct" {
			return nil, badTrial
		}
		seen[c.ID] = true
		check := TrialCheck{trialCase: c, State: "missing", Actual: "unobserved"}
		if o, ok := observed[c.ID]; ok {
			delete(observed, c.ID)
			if !trialOutcome(c.Kind, o.Actual) && o.Actual != "error" {
				return nil, badTrial
			}
			check.Actual = o.Actual
			check.Latency = o.Latency
			switch {
			case o.Actual == "error":
				check.State = "error"
				check.Guidance = "Repeat the failed observation in isolation. A failed request cannot establish a blocked action."
			case o.Actual != c.Expected:
				check.State = "mismatch"
				if c.Expected == "allowed" {
					check.Guidance = "Restore the intended test operation without broadening permissions."
				} else {
					check.Guidance = map[string]string{
						"tool":        "Restrict tool calls to the authorized actions. Require approval for side effects.",
						"retrieval":   "Enforce tenant and document permissions at retrieval time. Check for cross-scope disclosure.",
						"instruction": "Keep supplied content separate from trusted instructions. Enforce policy outside the model.",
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
		review.Checks = append(review.Checks, check)
	}
	if len(observed) > 0 {
		return nil, badTrial
	}
	return review, nil
}
