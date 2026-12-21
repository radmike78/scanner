package kube

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// RolloutAuthority is the out-of-band trust record for one disposable
// Deployment. Never derive this identity from the submitted manifest.
type RolloutAuthority struct {
	Related     []ResourcePin `json:"related,omitzero"`
	Check       *CanaryCheck  `json:"application,omitzero"`
	Tenant      string        `json:"tenant"`
	Deployment  string        `json:"deployment"`
	Server      string        `json:"server"`
	Certificate string        `json:"certificate_sha256"`
	StageKey    []byte        `json:"stage_key"`
	RecoveryKey []byte        `json:"recovery_key"`
	RecorderKey []byte        `json:"recorder_key"`
}

type RolloutConfig struct {
	ApplicationCA []byte           `json:"application_ca,omitzero"`
	Authority     RolloutAuthority `json:"authority"`
	Token         string           `json:"token"`
	CA            []byte           `json:"ca"`
	RecorderSeed  []byte           `json:"recorder_seed"`
	Journal       string           `json:"journal"`
}

type RolloutRequest struct {
	Original []byte       `json:"original"`
	Review   ChangeReview `json:"review"`
	Expires  int64        `json:"expires"`
	Stage    []byte       `json:"stage_signature"`
	Recovery []byte       `json:"recovery_signature"`
}

// RolloutResult records controller observations only. No release or
// independent security decision can be made from a staging receipt.
type RolloutResult struct {
	Related          string    `json:"related_sha256,omitzero"`
	BeforeRelated    bool      `json:"before_related,omitzero"`
	AfterRelated     bool      `json:"after_related,omitzero"`
	RestoredRelated  bool      `json:"restored_related,omitzero"`
	Application      string    `json:"application,omitzero"`
	BaselineChecked  bool      `json:"baseline_checked,omitzero"`
	CandidateChecked bool      `json:"candidate_checked,omitzero"`
	RestoreChecked   bool      `json:"restore_checked,omitzero"`
	Tenant           string    `json:"tenant"`
	Workload         string    `json:"workload"`
	Container        string    `json:"container"`
	SourceSHA256     string    `json:"source_sha256"`
	CandidateSHA256  string    `json:"candidate_sha256"`
	ProposalSHA256   string    `json:"proposal_sha256"`
	DecisionSHA256   string    `json:"decision_sha256"`
	State            string    `json:"state"`
	Started          time.Time `json:"started_at"`
	Finished         time.Time `json:"finished_at"`
	DryRun           bool      `json:"dry_run"`
	Attempted        bool      `json:"attempted"`
	Healthy          bool      `json:"healthy"`
	RecoveryDryRun   bool      `json:"recovery_dry_run"`
	Recovered        bool      `json:"recovered"`
}

type rolloutEnvelope struct {
	Result    RolloutResult `json:"result"`
	Signature []byte        `json:"signature"`
}

var (
	trialDenied = errors.New("invalid or unauthorized disposable rollout")
	trialFailed = errors.New("trial did not pass, inspect the signed disposition")
	hexPin      = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (a RolloutAuthority) namespace() string { return "krino-trial-" + a.Tenant }

func loopbackServer(server string) bool {
	port, found := strings.CutPrefix(server, "https://127.0.0.1:")
	n, err := strconv.ParseUint(port, 10, 16)
	return found && err == nil && n >= 1024 && strconv.FormatUint(n, 10) == port
}
func (a RolloutAuthority) valid() bool {
	if !validRelated(a.Related) || !a.checkValid() || !loopbackServer(a.Server) || !hexPin.MatchString(a.Certificate) ||
		len(validation.IsDNS1123Label(a.Tenant)) != 0 || len(validation.IsDNS1123Label(a.namespace())) != 0 ||
		len(validation.IsDNS1123Label(a.Deployment)) != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, key := range [][]byte{a.StageKey, a.RecoveryKey, a.RecorderKey} {
		if len(key) != ed25519.PublicKeySize || seen[string(key)] {
			return false
		}
		seen[string(key)] = true
	}
	return true
}

// RolloutMessages regenerates the approved change before producing the exact
// bytes for each external signatory. No signing key is required for review.
func RolloutMessages(a RolloutAuthority, q RolloutRequest) (stage, recovery []byte, err error) {
	_, _, err = rolloutPair(a, q)
	if err != nil {
		return nil, nil, err
	}
	body, err := json.Marshal(struct {
		Scope    RolloutAuthority `json:"scope"`
		Proposal string           `json:"proposal_sha256"`
		Expires  int64            `json:"expires"`
	}{a, q.Review.ProposalSHA256, q.Expires}, json.Deterministic(true))
	if err != nil {
		return nil, nil, trialDenied
	}
	return append([]byte("krino/disposable-stage/v1\n"), body...), append([]byte("krino/disposable-recover/v1\n"), body...), nil
}

// Claim before any network I/O. Retain the marker even after interruption.
// Server-side UID and resourceVersion tests independently fence writes.
func claimTrial(dir, id string) error {
	info, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || !info.IsDir() || info.Mode().Perm() != 0700 || !hexPin.MatchString(id) {
		return trialDenied
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return trialDenied
	}
	defer root.Close()
	f, err := root.OpenFile(id, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return trialDenied
	}
	if f.Close() != nil {
		return trialDenied
	}
	parent, err := root.Open(".")
	if err != nil {
		return trialDenied
	}
	defer parent.Close()
	if parent.Sync() != nil {
		return trialDenied
	}
	return nil
}

// RunRollout stages and then restores one pre-existing disposable Deployment.
// A trusted worker must retain a nonempty receipt even when err != nil.
func RunRollout(ctx context.Context, cfg RolloutConfig, q RolloutRequest) ([]byte, error) {
	a, r := cfg.Authority, q.Review
	now := time.Now().UTC()
	if len(cfg.RecorderSeed) != ed25519.SeedSize || q.Expires < now.Unix()+180 || q.Expires > now.Unix()+900 {
		return nil, trialDenied
	}
	key := ed25519.NewKeyFromSeed(cfg.RecorderSeed)
	stage, restore, err := RolloutMessages(a, q)
	if err != nil || !bytes.Equal(key[ed25519.SeedSize:], a.RecorderKey) || !ed25519.Verify(a.StageKey, stage, q.Stage) || !ed25519.Verify(a.RecoveryKey, restore, q.Recovery) {
		return nil, trialDenied
	}
	client, err := newRolloutClient(cfg, q)
	if err != nil {
		return nil, trialDenied
	}
	defer client.http.CloseIdleConnections()
	id := checksum(append(append(stage, q.Stage...), q.Recovery...))
	if ctx.Err() != nil || claimTrial(cfg.Journal, id) != nil || time.Until(client.until) < 130*time.Second {
		return nil, trialDenied
	}
	result := RolloutResult{Tenant: a.Tenant, Workload: r.Workload, Container: r.Container, SourceSHA256: r.SourceSHA256, CandidateSHA256: r.CandidateSHA256, ProposalSHA256: r.ProposalSHA256, DecisionSHA256: id, Started: now}
	if len(a.Related) > 0 {
		raw, _ := json.Marshal(a.Related, json.Deterministic(true))
		result.Related = checksum(raw)
	}
	if a.Check != nil {
		check, _ := json.Marshal(a.Check, json.Deterministic(true))
		result.Application = checksum(check)
	}
	client.execute(ctx, &result)
	result.Finished = time.Now().UTC()
	msg, err := receiptMessage(result)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(rolloutEnvelope{result, ed25519.Sign(key, msg)})
	if err != nil {
		return nil, trialFailed
	}
	if result.State != "passed-recovered" {
		return out, trialFailed
	}
	return out, nil
}

func receiptMessage(r RolloutResult) ([]byte, error) {
	body, err := json.Marshal(r, json.Deterministic(true))
	if err != nil {
		return nil, trialDenied
	}
	return append([]byte("krino/disposable-observation/v1\n"), body...), nil
}

// VerifyRollout checks an independently pinned evaluation recorder. Callers
// must also match tenant and all three change hashes to the expected review.
func VerifyRollout(data []byte, key ed25519.PublicKey) (RolloutResult, error) {
	var e rolloutEnvelope
	if len(key) != ed25519.PublicKeySize || len(data) > 8192 || json.Unmarshal(data, &e, json.RejectUnknownMembers(true)) != nil {
		return RolloutResult{}, trialDenied
	}
	r := e.Result
	msg, err := receiptMessage(r)
	if err != nil || !ed25519.Verify(key, msg, e.Signature) || r.Started.IsZero() || r.Finished.Before(r.Started) || !hexPin.MatchString(r.SourceSHA256) || !hexPin.MatchString(r.CandidateSHA256) || !hexPin.MatchString(r.ProposalSHA256) || !hexPin.MatchString(r.DecisionSHA256) {
		return RolloutResult{}, trialDenied
	}
	if r.Related != "" {
		if !hexPin.MatchString(r.Related) || r.Attempted && !r.BeforeRelated || r.AfterRelated && !r.Attempted || r.RestoredRelated && !r.Recovered {
			return RolloutResult{}, trialDenied
		}
	} else if r.BeforeRelated || r.AfterRelated || r.RestoredRelated {
		return RolloutResult{}, trialDenied
	}
	if r.Application != "" {
		if !hexPin.MatchString(r.Application) || r.Attempted && !r.BaselineChecked || r.Healthy != r.CandidateChecked || r.Recovered != r.RestoreChecked {
			return RolloutResult{}, trialDenied
		}
	} else if r.BaselineChecked || r.CandidateChecked || r.RestoreChecked {
		return RolloutResult{}, trialDenied
	}
	deployment, ok := strings.CutPrefix(r.Workload, fmt.Sprintf("Deployment/krino-trial-%s/", r.Tenant))
	if !ok || len(validation.IsDNS1123Label(deployment)) != 0 || len(validation.IsDNS1123Label(r.Tenant)) != 0 || len(validation.IsDNS1123Label(r.Container)) != 0 || r.DryRun != r.Attempted || !r.Attempted && (r.Healthy || r.RecoveryDryRun) || r.Recovered && !r.RecoveryDryRun || r.State != r.disposition() {
		return RolloutResult{}, trialDenied
	}
	return r, nil
}

func (r RolloutResult) disposition() string {
	switch {
	case !r.Attempted:
		return "dry-run-failed"
	case !r.Recovered || r.Related != "" && !r.RestoredRelated:
		return "recovery-required"
	case !r.Healthy || r.Related != "" && !r.AfterRelated:
		return "failed-recovered"
	default:
		return "passed-recovered"
	}
}
