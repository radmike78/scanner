package main

import (
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
	"net/http"
)

type manifestComparison struct {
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
	send(w, 200, result)
}
