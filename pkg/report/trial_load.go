package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"io"
	"time"
)

type loadEnvelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type loadRecord struct {
	Schema     string              `json:"schema"`
	Deployment DeploymentScope     `json:"deployment"`
	Runtime    trialRuntime        `json:"runtime"`
	Inventory  artifactObservation `json:"inventory"`
}

// TrialLoad compares two different observations. A signed loader receipt
// describes the instrumented read path, not all inputs or inference behavior.
type TrialLoad struct {
	State   string               `json:"state"`
	Signer  string               `json:"signer_sha256,omitempty"`
	Receipt string               `json:"receipt_sha256,omitempty"`
	Reads   *TrialArtifactReview `json:"reads,omitempty"`
}

func (r *TrialReview) compareLoad(p trialPlan, run trialReceipt) error {
	if p.Loader == "" {
		if run.Load != nil {
			return badTrial
		}
		return nil
	}
	e := run.Load
	if p.Deployment == nil || r.Artifacts == nil || r.Publisher == nil || e == nil || len(e.Signature) != 64 {
		return badTrial
	}
	raw, signer, err := authenticate(bytes.NewReader(e.Payload), bytes.NewReader(e.Signature), bytes.NewBufferString(p.Loader), 32<<10)
	var m loadRecord
	if err != nil || signer == r.Observer || signer == r.Publisher.Signer || checkComplexity(raw) != nil ||
		json.Unmarshal(raw, &m, json.RejectUnknownMembers(true)) != nil || m.Schema != "krino.loader/v1" ||
		!p.Deployment.matches(&m.Deployment) || run.Runtime == nil || *run.Runtime != m.Runtime || run.Inventory == nil ||
		m.Inventory.Plan != r.Plan || m.Inventory.Measured.Before(run.Inventory.Measured) ||
		m.Inventory.Measured.After(run.Observed) || run.Observed.Sub(m.Inventory.Measured) > 5*time.Minute {
		return badTrial
	}
	reads, err := compareTrialArtifacts(p.Publisher, &m.Inventory)
	if err != nil || reads == nil {
		return badTrial
	}
	state := reads.State
	if state == "matched" && (r.Runtime.State != "matched" || r.Artifacts.State != "matched") {
		state = "review"
	}
	r.Load = &TrialLoad{state, signer, contextHash(raw), reads}
	return nil
}

// MeasureModelRead wraps one instrumented read in the owner's isolated loader.
// Only use previously validated immutable input. Do not serve the result before
// comparison. No deserialization, signing keys or files are handled here.
func MeasureModelRead(name string, size int64, source io.Reader, consume func(io.Reader) error) (string, error) {
	if !trialID.MatchString(name) || size < 1 || size > MaxModelBytes || source == nil || consume == nil {
		return "", badTrial
	}
	h := sha256.New()
	limited := &io.LimitedReader{R: source, N: size}
	if err := consume(io.TeeReader(limited, h)); err != nil || limited.N != 0 {
		return "", badTrial
	}
	var extra [1]byte
	if n, err := source.Read(extra[:]); n != 0 || err != io.EOF {
		return "", badTrial
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
