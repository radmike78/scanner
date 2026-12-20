package automation

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

// An independent assessor signs a binding to three existing coverage-v2
// exchanges. The builder cannot select this key or assert scanner coverage.
type imageAssessment struct {
	Additional  []vendorDecision      `json:"additional_vendor_decisions,omitempty"`
	Tests       map[string]imageProbe `json:"independent_tests"`
	Controls    map[string]string     `json:"control_evidence"`
	Record      string                `json:"record_sha256"`
	Application string                `json:"application"`
	Issued      time.Time             `json:"issued_at"`
	Expires     time.Time             `json:"expires_at"`
	Vendor      vendorDecision        `json:"vendor"`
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

func (d packet) checkAssessment(result *ImageReview, record []byte, assessor, authority string, limits map[string]int, targets map[string]string, now time.Time, inventories [2]trialInventory) error {
	var a imageAssessment
	r := result.Record
	evidence := d.verify("assessment", assessor, &a)
	if evidence == nil || a.Record != digest(record) || len(a.Phases) != 3 || !ident.MatchString(a.Application) || a.Issued.After(now) || !now.Before(a.Expires) || a.Expires.Sub(time.Unix(int64(r.At), 0)) > 24*time.Hour {
		return badTrial
	}
	decisions, expires := a.decisions(r, targets, now)
	if decisions == nil {
		return badTrial
	}
	result.AssessmentDigest = digest(evidence)
	result.Assessed = a.Issued
	result.ValidUntil = expires
	result.Holds = nil
	var sets [3]observationSet
	previous := time.Unix(int64(r.At), 0)
	var initial []report.RunCoverage
	baseline := map[string]map[report.Software]bool{}
	fixes := map[issueKey]fixDecision{}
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
		if p.Authentication.KeyDigest == authority {
			return badTrial
		}
		if p.Authentication.ValidUntil.Before(result.ValidUntil) {
			result.ValidUntil = p.Authentication.ValidUntil
		}
		previous = p.Captured
		if i == 0 {
			initial = p.Coverage
		}
		stageIndex := i % 2
		syft := coordinates(inventories[stageIndex])
		byEngine := map[string]map[string]report.Software{}
		for j, c := range p.Coverage {
			first := initial[j]
			if c.Status != "complete" || c.Asset != stage.Manifest || c.Image == nil || c.Image.Platform != r.Platform || c.App != a.Application || c.Engine != first.Engine || c.Version != first.Version || c.Image.Configuration != first.Image.Configuration || c.Image.Grype != first.Image.Grype || (c.Image.Grype.Bytes != 0 && c.Image.Grype.Scope != r.Tenant) || c.Image.Database != first.Image.Database || !c.Image.Issued.Equal(first.Image.Issued) || !c.Image.Expires.Equal(first.Image.Expires) || c.Lineage != first.Lineage || c.Feed != first.Feed {
				return badTrial
			}
			items, e := report.EnginePackages(d.bound("object-"+c.Image.Inventory, 4<<20, c.Image.Inventory), c)
			if e != nil || byEngine[c.Engine] != nil {
				return badTrial
			}
			byEngine[c.Engine] = items
			normalized, e := reconcileInventory(items, syft, r.Changes, stageIndex)
			if e != nil {
				return badTrial
			}
			if i == 0 {
				baseline[c.Engine] = normalized
			} else if !maps.Equal(baseline[c.Engine], normalized) {
				return badTrial
			}
			result.Comparisons = append(result.Comparisons, inventoryCheck{Phase: name, Coverage: c, Expected: len(syft), Matched: len(items)})
		}
		if missing := missingCoordinates(byEngine, syft); missing > 0 {
			result.Holds = append(result.Holds, fmt.Sprintf("%s has %d Syft package coordinates outside all independent inventories.", name, missing))
		}
		checked, e := scopedClaims(p, byEngine)
		if e != nil {
			return badTrial
		}
		for n, v := range decisions {
			target := issueKey{v.CVE, v.Component}
			claims, e := imageClaims(checked, v, []string{v.Installed, v.Candidate, v.Installed}[i])
			if e != nil {
				return e
			}
			if n == 0 {
				sets[i] = claims
			} else {
				// Use only the decisions scoped to this second package, including
				// any untargeted findings on that same package.
				for k, m := range claims {
					if k.component == v.Component {
						sets[i][k] = m
					}
				}
			}
			fixes[target] = fixDecision{v.Result == "fixed" && (v.Path == "vendor-update" || v.Path == "vendor-backport"), v.Result == "mitigated"}
		}
	}
	q := Qualification{Recovery: true}
	q.classifyIssues(sets, 4, fixes)
	result.Findings = q.Findings
	if result.PermitExpired || r.State != "validation pending" || !result.Application || !result.Recovery {
		result.Holds = append(result.Holds, "Expired build permit or unsuccessful trial.")
	}
	if len(a.Tests) != 4 || len(a.Controls) != 3 {
		return badTrial
	}
	for _, name := range []string{"original", "candidate", "restart", "recovery"} {
		v, ok := a.Tests[name]
		measured := r.Tests[name]
		if measured.Installed != nil && (!maps.Equal(measured.Installed, v.Installed) || measured.Utils != v.Utils || measured.Bundle != v.Bundle || v.Withdrawn == nil || !slices.Equal(v.Withdrawn, measured.Withdrawn)) {
			return badTrial
		}
		if !ok || !v.Passed || !v.passes(limits) || len(targets) > 0 && v.Client == nil {
			if name == "recovery" {
				result.Recovery = false
			} else {
				result.Application = false
			}
			result.Holds = append(result.Holds, "Independent test failed or incomplete.")
		}
	}
	for _, name := range phaseNames {
		var controls struct {
			Manifest string            `json:"manifest"`
			Checks   map[string]string `json:"checks"`
		}
		expected := r.Original.Manifest
		if name == "candidate" {
			expected = r.Candidate.Manifest
		}
		if !imageDecode(d.bound(name+".controls", 65536, a.Controls[name]), &controls) || controls.Manifest != expected {
			return badTrial
		}
		required := []string{"nonroot", "permissions", "secrets", "provenance", "base_support", "repositories", "dependency_integrity", "security_configuration", "isolation", "resource_limits"}
		if len(controls.Checks) != len(required) {
			return badTrial
		}
		for _, check := range required {
			if controls.Checks[check] != "pass" {
				result.Holds = append(result.Holds, name+" control missing or failed: "+check)
			}
		}
	}
	result.Holds = append(result.Holds, q.Holds...)
	result.Recovery = result.Recovery && q.Recovery
	result.Qualified = result.VerifiedImages && result.ReplayedInventory && len(result.Holds) == 0 && result.Recovery && result.Application && q.Classification == "remediated" && now.Before(result.ValidUntil)
	return nil
}

// Preserve legacy single-target receipts. A coordinated job additionally
// binds every target to a distinct independently signed assessment entry.
func (a imageAssessment) decisions(r imageReceipt, targets map[string]string, now time.Time) ([]vendorDecision, time.Time) {
	if len(a.Additional) > 1 || len(targets) == 0 && len(a.Additional) != 0 || len(targets) > 0 && len(targets) != 1+len(a.Additional) {
		return nil, time.Time{}
	}
	out := append([]vendorDecision{a.Vendor}, a.Additional...)
	expires := a.Expires
	seen := map[string]bool{}
	for i, v := range out {
		key := v.Scope.Ecosystem + ":" + v.Component
		delta := r.Changes[key]
		if seen[key] || len(targets) > 0 && targets[key] != v.CVE || len(delta) != 2 || delta[0] != v.Installed || delta[1] != v.Candidate || v.Installed == v.Candidate || v.CVE == "" || v.Reference == "" || v.Scope.Distribution != r.Family || v.Scope.Platform != r.Platform || v.Scope.Stream != trialStream(r.Family) || v.Issued.IsZero() || v.Issued.After(a.Issued) || !now.Before(v.Expires) {
			return nil, time.Time{}
		}
		seen[key] = true
		out[i].Component = key
		if v.Expires.Before(expires) {
			expires = v.Expires
		}
	}
	return out, expires
}
