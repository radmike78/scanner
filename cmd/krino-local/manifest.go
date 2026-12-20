package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"

	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
)

type manifestComparison struct {
	Owner     *kube.OwnerReview      `json:"owner,omitempty"`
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
	if len(p.Files) < 1 || len(p.Files) > 4 || len(p.Targets) != 0 || (p.Container == "") != (p.Digest == "" && !p.Harden) {
		http.Error(w, "Select one manifest. For a change, specify the container and a replacement digest or hardening.", 400)
		return
	}
	// The two re-renders are optional. They cannot replace the workload,
	// the reviewed source or a signed staging decision.
	var workload, owner string
	for name := range p.Files {
		if len(p.Files) == 1 {
			workload = name
			break
		}
		switch name {
		case "values.yaml", "values.yml", "values.json", "kustomization.yaml", "kustomization.yml":
			if owner != "" {
				http.Error(w, "Select a single owner file.", 400)
				return
			}
			owner = name
		case "candidate.rendered.yaml", "recovered.rendered.yaml":
		default:
			if workload != "" {
				http.Error(w, "Select a single original workload.", 400)
				return
			}
			workload = name
		}
	}
	if len(p.Files) > 1 && (workload == "" || owner == "" || p.Container == "" || len(p.Receipt) > 0) {
		http.Error(w, "Choose one original workload and its source for an existing change. Review staging receipts separately.", 400)
		return
	}
	raw := p.Files[workload]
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
					// A proposed specification cannot inherit an observed running status.
					v.PodStatus = nil
					result.Change, result.Candidate, result.Hold = &change, v, ""
				}
			}
		}
	}
	if owner != "" {
		if result.Change == nil {
			http.Error(w, "Review a valid workload change first.", 422)
			return
		}
		preview, err := kube.PreviewOwner(raw, workload, owner, p.Files[owner], p.Files["candidate.rendered.yaml"], p.Files["recovered.rendered.yaml"], *result.Change)
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		result.Owner = &preview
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
