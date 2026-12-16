package automation

import (
	"time"

	"github.com/radmike78/scanner/pkg/provenance/blobproof"
)

// Human approval is only for retaining an offline evaluation candidate.
// The proof is consumed on each read. It is never a deployment credential.
type imageApproval struct {
	Decision   string    `json:"decision"`
	Tenant     string    `json:"tenant"`
	Assessment string    `json:"assessment_sha256"`
	Record     string    `json:"record_sha256"`
	Manifest   string    `json:"manifest"`
	Signature  string    `json:"signature_sha256"`
	Issued     time.Time `json:"issued_at"`
	Expires    time.Time `json:"expires_at"`
}

func (d packet) decision(r *ImageReview, rec, assessor, release, approver string, now time.Time) error {
	if release == "" {
		if approver != "" {
			return badTrial
		}
		if r.Qualified {
			r.Holds = append(r.Holds, "Awaiting signature.")
		}
		return nil
	}
	if !r.Qualified || release == rec || release == assessor {
		return badTrial
	}
	stage := r.Record.Candidate
	signature := d.get("candidate.bundle", 4096)
	m := d.bound("candidate.manifest.json", 65536, stage.Manifest[len("sha256:"):])
	if _, err := blobproof.VerifyPrivate(m, d.get("release.pub", 4096), signature, nil, nil, release); err != nil {
		return badTrial
	}
	r.Signed = true
	if approver == "" {
		r.Holds = append(r.Holds, "Awaiting human approval.")
		return nil
	}
	if approver == rec || approver == assessor || approver == release {
		return badTrial
	}
	var a imageApproval
	if d.verify("approval", approver, &a) == nil || a.Tenant != r.Record.Tenant || a.Record != r.RecordDigest || a.Assessment != r.AssessmentDigest || a.Manifest != stage.Manifest || a.Signature != digest(signature) ||
		a.Issued.Before(r.Assessed) || a.Issued.After(now) || !now.Before(a.Expires) || a.Expires.After(r.ValidUntil) {
		return badTrial
	}
	switch a.Decision {
	case "retain-for-evaluation":
		r.Approved = true
	case "reject":
		r.Holds = append(r.Holds, "Reviewer rejected the candidate.")
	default:
		return badTrial
	}
	return nil
}
