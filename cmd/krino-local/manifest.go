package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"

	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
)

type manifestComparison struct {
	Rollout   *kube.RolloutResult    `json:"rollout,omitempty"`
	Recorder  string                 `json:"recorder,omitempty"`
	Original  *report.ManifestReview `json:"original"`
	Change    *kube.ChangeReview     `json:"change,omitempty"`
	Candidate *report.ManifestReview `json:"candidate,omitempty"`
	Hold      string                 `json:"hold,omitempty"`
}

// A refusal to change a workload must not hide the original findings.
// Neither document is stored, returned or submitted to a cluster.
func (p *projectRequest) manifest(w http.ResponseWriter) {
	if len(p.Files) != 1 || len(p.Targets) != 0 || (p.Container == "") != (p.Digest == "" && !p.Harden) {
		http.Error(w, "Select one manifest. For a change, specify the container and a replacement digest or hardening.", 400)
		return
	}
	var raw []byte
	for _, data := range p.Files {
		raw = data
	}
	original, err := report.ReviewWorkload(raw)
	if err != nil {
		http.Error(w, "Supply one supported Kubernetes workload as unambiguous YAML or JSON.", 422)
		return
	}
	result := manifestComparison{Original: original}
	if p.Container != "" {
		change, err := kube.PreviewChange(raw, p.Container, p.Digest, p.Harden)
		result.Hold = "Check the explicit namespace, container name, original image digest and existing security settings."
		if err == nil && change.SourceSHA256 == original.SHA256 {
			if next, err := kube.RenderCandidate(raw, change); err == nil {
				if v, err := report.ReviewWorkload(next); err == nil && v.SHA256 == change.CandidateSHA256 && v.Kind == original.Kind && v.Name == original.Name && v.Namespace == original.Namespace {
					result.Change, result.Candidate, result.Hold = &change, v, ""
				}
			}
		}
	}
	if len(p.Receipt) > 0 {
		key, err := hex.DecodeString(p.Recorder)
		change := result.Change
		r, verifyErr := kube.VerifyRollout(p.Receipt, ed25519.PublicKey(key))
		if err != nil || verifyErr != nil || change == nil || r.Tenant != "local" || r.Workload != change.Workload || r.Container != change.Container || r.SourceSHA256 != change.SourceSHA256 || r.ProposalSHA256 != change.ProposalSHA256 || r.CandidateSHA256 != change.CandidateSHA256 {
			http.Error(w, "The staging receipt could not be verified against this recorder and exact change. Remove both inputs for a static review.", 422)
			return
		}
		result.Rollout, result.Recorder = &r, p.Recorder
	}
	send(w, 200, result)
}
