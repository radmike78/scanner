package report

import (
	"regexp"

	"k8s.io/apimachinery/pkg/util/validation"
)

// DeploymentScope is an exact subject asserted by both the owner and the
// observer. This claim alone never establishes a match to running inventory.
type DeploymentScope struct {
	Cluster    string `json:"cluster"`
	Reader     string `json:"reader_sha256"`
	Namespace  string `json:"namespace"`
	Pod        string `json:"pod"`
	UID        string `json:"pod_uid"`
	Container  string `json:"container"`
	Repository string `json:"repository"`
	Image      string `json:"image_sha256"`
}

var repositoryName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?(/[a-z0-9][a-z0-9_.-]*)+$`)

func (s *DeploymentScope) valid(basis string) bool {
	return s == nil || basis == "lab" && validDigest(s.Reader) && validDigest(s.Image) &&
		len(validation.IsDNS1123Label(s.Cluster)) == 0 && len(validation.IsDNS1123Label(s.Namespace)) == 0 &&
		len(validation.IsDNS1123Subdomain(s.Pod)) == 0 && trialID.MatchString(s.UID) &&
		len(validation.IsDNS1123Label(s.Container)) == 0 && len(s.Repository) <= 255 && repositoryName.MatchString(s.Repository)
}

func (s *DeploymentScope) matches(observed *DeploymentScope) bool {
	return s == observed || s != nil && observed != nil && *s == *observed
}

// TrialPublisher pins a publisher separately from the trial observer. Only
// identity hashes enter the review. This is a statement check, not an
// independent measurement of the bytes loaded by the server.
type trialPublisher struct {
	Artifacts []trialArtifact `json:"artifacts,omitzero"`
	Name      string          `json:"name"`
	Public    string          `json:"public_pem"`
	Builder   string          `json:"builder"`
	Statement string          `json:"statement_sha256"`
}

type TrialStatement struct {
	Signer    string `json:"signer_spki_sha256"`
	Statement string `json:"statement_sha256"`
	Envelope  string `json:"envelope_sha256"`
	Builder   string `json:"builder_id_sha256"`
}

func (p *trialPublisher) verify(model, observer string, envelope []byte) (*TrialStatement, error) {
	if p == nil && envelope == nil {
		return nil, nil
	}
	if p == nil || len(envelope) == 0 || len(envelope) > 128<<10 || !validDigest(p.Statement) ||
		len(p.Public) > 4096 || !label(p.Name) || !modelURI(p.Builder) {
		return nil, badTrial
	}
	subject := ModelEvidence{Name: p.Name, Digest: model, Provenance: p.Statement}
	expected, err := p.subjects(model)
	if err != nil {
		return nil, err
	}
	m, statement, err := subject.verifySubjects(envelope, []byte(p.Public), ModelTarget{Builder: p.Builder}, expected)
	if err != nil || m.SPKI == observer {
		return nil, badTrial
	}
	return &TrialStatement{Signer: m.SPKI, Statement: statement, Envelope: m.Envelope, Builder: m.Builder}, nil
}

// Observers report aggregate process CPU time and wall time over the run.
// Multithreaded CPU time may exceed elapsed time. A missing measurement
// cannot be treated as zero consumption.
func (r *TrialReview) resources(p trialPlan, run trialReceipt) error {
	if p.MaxCPU == 0 && p.MaxElapsed == 0 && run.CPU == 0 && run.Elapsed == 0 {
		return nil
	}
	const dayUS = 86400 * 1000000
	if p.MaxCPU <= 0 || p.MaxElapsed <= 0 || p.MaxElapsed > dayUS || p.MaxCPU > 1024*dayUS ||
		run.CPU <= 0 || run.Elapsed <= 0 || run.Elapsed > dayUS || run.CPU > 1024*dayUS ||
		run.Elapsed > run.Observed.Sub(p.Issued).Microseconds() {
		return badTrial
	}
	for _, o := range run.Results {
		if int64(o.Latency) > run.Elapsed {
			return badTrial
		}
	}
	r.MaxCPU, r.CPU, r.MaxElapsed, r.Elapsed = p.MaxCPU, run.CPU, p.MaxElapsed, run.Elapsed
	if run.CPU > p.MaxCPU || run.Elapsed > p.MaxElapsed {
		r.Budget = "exceeded"
	}
	return nil
}
