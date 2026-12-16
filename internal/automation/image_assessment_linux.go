package automation

import (
	"bytes"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
	"io"
	"time"
)

// An independent assessor signs a binding to three existing coverage-v2
// exchanges. The builder cannot select this key or assert scanner coverage.
type imageAssessment struct {
	Record      string         `json:"record_sha256"`
	Application string         `json:"application"`
	Issued      time.Time      `json:"issued_at"`
	Expires     time.Time      `json:"expires_at"`
	Vendor      vendorDecision `json:"vendor"`
	Phases      map[string]struct {
		Snapshot string `json:"snapshot_sha256"`
		Policy   string `json:"policy_sha256"`
	} `json:"phases"`
}

func imageClaims(p *report.Portfolio, v vendorDecision, version string) (observationSet, error) {
	out := observationSet{}
	for _, f := range p.Findings {
		k := issueKey{f.Advisory, f.Component}
		if out[k] != nil || f.Installed == "" {
			return nil, badTrial
		}
		m := map[string]string{}
		for _, ev := range f.Evidence {
			status := ev.Disposition
			if ev.Status != "complete" || status == "" {
				status = "unknown"
			}
			if f.Component == v.Component && (f.Installed != version || ev.Package == nil || *ev.Package != v.Scope) {
				status = "unknown"
			}
			if prev, ok := m[ev.Engine]; ok && prev != status || f.Conflict || len(f.Overlap.Disagreements) > 0 || f.Intelligence.Incident || f.Intelligence.Confidence == "conflicting" {
				status = "disputed"
			}
			m[ev.Engine] = status
		}
		out[k] = m
	}
	return out, nil
}

func (d packet) checkAssessment(result *ImageReview, record []byte, assessor string, now time.Time) error {
	var a imageAssessment
	r := result.Record
	if d.verify("assessment", assessor, &a) == nil || a.Record != digest(record) || len(a.Phases) != 3 || !ident.MatchString(a.Application) || a.Issued.After(now) || !now.Before(a.Expires) || a.Expires.Sub(time.Unix(int64(r.At), 0)) > 24*time.Hour {
		return badTrial
	}
	v := a.Vendor
	delta := r.Changes[v.Scope.Ecosystem+":"+v.Component]
	if len(delta) != 2 || delta[0] != v.Installed || delta[1] != v.Candidate || v.Installed == v.Candidate || v.CVE == "" || v.Reference == "" || v.Scope.Distribution != r.Family || v.Scope.Platform != r.Platform || v.Scope.Stream != map[string]string{"debian": "13", "ubuntu": "24.04", "alpine": "3.24"}[r.Family] || v.Issued.IsZero() || v.Issued.After(a.Issued) || !now.Before(v.Expires) {
		return badTrial
	}
	var sets [3]observationSet
	previous := time.Unix(int64(r.At), 0)
	var initial []report.RunCoverage
	for i, name := range phaseNames {
		phase := a.Phases[name]
		stage := r.Original
		if i == 1 {
			stage = r.Candidate
		}
		source := func(snapshot, policy string) (report.ImageOriginals, error) {
			if snapshot != phase.Snapshot || policy != phase.Policy {
				return nil, badTrial
			}
			return func(asset, engine, kind, pin string) (io.ReadCloser, error) {
				if asset != stage.Manifest || !hash.MatchString(pin) {
					return nil, badTrial
				}
				f, _, err := fileguard.LocalFile(d.root, "object-"+pin, 128<<20, true)
				return f, err
			}, nil
		}
		p, err := report.ReadVerifiedImagePortfolio(bytes.NewReader(d.bound(name+".snapshot", 4<<20, phase.Snapshot)), bytes.NewReader(d.get(name+".sig", 64)), bytes.NewReader(d.get("scan.pem", 4096)), bytes.NewReader(d.bound(name+".coverage", 64<<10, phase.Policy)), "", now, source)
		if err != nil || p.Authentication == nil || p.Authentication.Gaps != 0 || p.Totals.Gaps != 0 || p.Totals.Assets != 1 || len(p.Coverage) != 4 || !p.Captured.After(previous) || p.Captured.After(a.Issued) {
			return badTrial
		}
		previous = p.Captured
		if i == 0 {
			initial = p.Coverage
		}
		for j, c := range p.Coverage {
			first := initial[j]
			if c.Status != "complete" || c.Asset != stage.Manifest || c.Image == nil || c.Image.Platform != r.Platform || c.App != a.Application || c.Engine != first.Engine || c.Version != first.Version || c.Image.Configuration != first.Image.Configuration || c.Image.Database != first.Image.Database || c.Lineage != first.Lineage || c.Feed != first.Feed {
				return badTrial
			}
		}
		sets[i], err = imageClaims(p, v, []string{v.Installed, v.Candidate, v.Installed}[i])
		if err != nil {
			return err
		}
	}
	q := Qualification{Recovery: true, Receipt: Receipt{Trial: &TrialInfo{Component: v.Component, Advisory: v.CVE}}}
	q.classify(sets, 4, v.Result == "fixed" && (v.Path == "vendor-update" || v.Path == "vendor-backport"), v.Result == "mitigated")
	result.Findings = q.Findings
	result.Holds[0] = "Control and independent application review required."
	result.Holds = append(result.Holds, q.Holds...)
	result.Recovery = result.Recovery && q.Recovery
	return nil
}
