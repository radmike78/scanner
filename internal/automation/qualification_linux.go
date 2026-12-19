package automation

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/provenance/blobproof"
	"github.com/radmike78/scanner/pkg/report"
)

var badTrial = errors.New("qualification withheld: missing, expired, untrusted or mismatched evidence")
var categories = []string{"service", "api", "database", "authentication", "authorization", "transaction", "data", "configuration", "dependencies", "performance", "reboot", "security_controls", "package_integrity"}
var phaseNames = []string{"before", "candidate", "recovery"}

type contract struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Expected string `json:"expected"`
	MaxMS    int    `json:"max_ms"`
}
type measurement struct {
	Value  string `json:"value"`
	Status string `json:"status"`
	MS     int    `json:"ms"`
}

// Profiles are supplied separately by the test authority. No command,
// executable, host or network address is interpreted by this verifier.
type testPolicy struct {
	Schema      string     `json:"schema"`
	Tenant      string     `json:"tenant"`
	Target      string     `json:"target"`
	Application string     `json:"application"`
	Executor    string     `json:"executor"`
	Assessor    string     `json:"assessor"`
	Permit      string     `json:"permit_sha256"`
	Worker      string     `json:"worker_spki_sha256"`
	Reviewer    string     `json:"reviewer_spki_sha256"`
	Coverage    string     `json:"coverage_sha256"`
	Vendor      string     `json:"vendor_sha256"`
	Regression  int        `json:"max_regression_percent"`
	Tests       []contract `json:"tests"`
}
type stageRecord struct {
	Boot          string                 `json:"boot"`
	Snapshot      string                 `json:"snapshot_sha256"`
	SBOM          string                 `json:"sbom_sha256"`
	Inventory     string                 `json:"inventory_sha256"`
	Controls      string                 `json:"controls_sha256"`
	Configuration string                 `json:"configuration_sha256"`
	Tests         map[string]measurement `json:"tests"`
}
type evaluation struct {
	Schema   string                 `json:"schema"`
	Assessor string                 `json:"assessor"`
	Policy   string                 `json:"profile_sha256"`
	Receipt  string                 `json:"receipt_sha256"`
	Issued   time.Time              `json:"issued_at"`
	Expires  time.Time              `json:"expires_at"`
	Phases   map[string]stageRecord `json:"phases"`
}
type conclusion struct {
	Advisory  string              `json:"advisory"`
	Component string              `json:"component"`
	State     string              `json:"state"`
	Why       string              `json:"why"`
	Claims    map[string][]string `json:"claims"`
}
type Qualification struct {
	ExecutorKey    string       `json:"worker_spki_sha256,omitempty"`
	AssessorKey    string       `json:"reviewer_spki_sha256,omitempty"`
	State          string       `json:"state"`
	Receipt        Receipt      `json:"receipt"`
	Classification string       `json:"target_classification"`
	Findings       []conclusion `json:"findings"`
	Holds          []string     `json:"holds"`
	Evidence       *evaluation  `json:"evidence,omitempty"`
	Checks         []contract   `json:"requirements,omitempty"`
	Changed        []string     `json:"changes"`
	Application    bool         `json:"application_passed"`
	Recovery       bool         `json:"recovery_verified"`
	Ready          bool         `json:"ready_for_review"`
	Production     bool         `json:"production_authorized"`
}

func (q *Qualification) hold(reason string) {
	if !slices.Contains(q.Holds, reason) {
		q.Holds = append(q.Holds, reason)
	}
}

func (p testPolicy) valid() bool {
	if p.Schema != "krino.qualification/v1" || !ident.MatchString(p.Tenant) || !hostID.MatchString(p.Target) || p.Application == "" ||
		!ident.MatchString(p.Executor) || !ident.MatchString(p.Assessor) || p.Executor == p.Assessor || !hash.MatchString(p.Permit) || !hash.MatchString(p.Worker) || p.Worker == p.Reviewer || !hash.MatchString(p.Reviewer) || !hash.MatchString(p.Coverage) || !hash.MatchString(p.Vendor) || p.Regression < 0 || p.Regression > 100 || len(p.Tests) > 64 {
		return false
	}
	seen := map[string]bool{}
	kinds := map[string]bool{}
	for _, c := range p.Tests {
		if !slices.Contains(categories, c.Category) || !ident.MatchString(c.Name) || seen[c.Name] || c.Expected == "" || len(c.Expected) > 128 || c.MaxMS < 1 || c.MaxMS > 600000 {
			return false
		}
		seen[c.Name], kinds[c.Category] = true, true
	}
	return len(kinds) == len(categories)
}

func (q *Qualification) assessTests(p testPolicy, e evaluation) {
	q.Checks = p.Tests
	q.Application = true
	q.Recovery = true
	base := e.Phases["before"]
	for _, phase := range phaseNames {
		s := e.Phases[phase]
		if s.Controls != base.Controls || s.Configuration != base.Configuration {
			q.hold(phase + " control or configuration drift")
			if phase == "recovery" {
				q.Recovery = false
			}
			q.Application = false
		}
		if len(s.Tests) != len(p.Tests) {
			q.hold(phase + " test set mismatch")
			q.Application = false
			if phase == "recovery" {
				q.Recovery = false
			}
		}
		for _, test := range p.Tests {
			v := s.Tests[test.Name]
			ok := v.Status == "passed" && v.Value == test.Expected && v.MS > 0 && v.MS <= test.MaxMS
			if ok && test.Category == "performance" && phase != "before" {
				b := base.Tests[test.Name].MS
				ok = b > 0 && b <= test.MaxMS && int64(v.MS)*100 <= int64(b)*int64(100+p.Regression)
			}
			if !ok {
				q.hold(phase + " test failed or incomplete: " + test.Name)
				q.Application = false
				if phase == "recovery" {
					q.Recovery = false
				}
			}
		}
	}
}

type issueKey struct{ advisory, component string }
type observationSet map[issueKey]map[string]string

func claims(p *report.Portfolio, versions map[string]string, scope report.PackageScope) (observationSet, error) {
	all := observationSet{}
	for _, f := range p.Findings {
		k := issueKey{f.Advisory, f.Component}
		if versions[f.Component] != f.Installed || f.Installed == "" || all[k] != nil {
			return nil, badTrial
		}
		m := map[string]string{}
		for _, o := range f.Evidence {
			status := o.Disposition
			if status == "" {
				status = "unknown"
			}
			if o.Package == nil || *o.Package != scope || o.Status != "complete" {
				status = "unknown"
			}
			if v, ok := m[o.Engine]; ok && v != status || f.Conflict {
				status = "disputed"
			}
			m[o.Engine] = status
		}
		all[k] = m
	}
	return all, nil
}

func consensus(m map[string]string, expected int) string {
	status := ""
	for _, v := range m {
		if v == "disputed" || status != "" && v != status {
			return "disputed"
		}
		status = v
	}
	if status == "affected" {
		return status
	}
	if len(m) != expected || status == "" {
		return "unknown"
	}
	return status
}

func (q *Qualification) classify(sets [3]observationSet, expected int, verifiedFix bool, mitigated bool) {
	t := q.Receipt.Trial
	target := issueKey{t.Advisory, t.Component}
	q.classifyIssues(sets, expected, map[issueKey]fixDecision{target: {verifiedFix, mitigated}})
}

type fixDecision struct{ fixed, mitigated bool }

// All signed targets must pass individually. Untargeted observations still
// participate, including newly introduced and disputed findings.
func (q *Qualification) classifyIssues(sets [3]observationSet, expected int, targets map[issueKey]fixDecision) {
	keys := map[issueKey]bool{}
	for k := range targets {
		keys[k] = true
	}
	for _, s := range sets {
		for k := range s {
			keys[k] = true
		}
	}
	for k := range keys {
		decision, target := targets[k]
		a, b, c := sets[0][k], sets[1][k], sets[2][k]
		issue := conclusion{Advisory: k.advisory, Component: k.component, State: "unverified", Why: "Missing or inconclusive evidence. Silence cannot establish a fix.", Claims: map[string][]string{}}
		for i, s := range sets {
			for eng, d := range s[k] {
				issue.Claims[phaseNames[i]] = append(issue.Claims[phaseNames[i]], eng+" · "+d)
			}
			slices.Sort(issue.Claims[phaseNames[i]])
		}
		before, after := consensus(a, expected), consensus(b, expected)
		if !sameClaims(a, c) {
			q.Recovery = false
			q.hold("Recovery observations differ from baseline")
		}
		switch {
		case before == "disputed" || after == "disputed" || consensus(c, expected) == "disputed":
			issue.State, issue.Why = "disputed", "Scanner observations or proposed corrections conflict."
		case after == "affected" && (before == "not_affected" || before == "fixed"):
			issue.State, issue.Why = "newly introduced", "Comparable baseline explicitly excluded this finding. The candidate reports it affected."
		case after == "affected" && before == "affected":
			issue.State, issue.Why = "unresolved", "The candidate still reports the affected component."
			if target && decision.mitigated {
				issue.State, issue.Why = "mitigated", "A compensating control was independently tested. Exposure remains open."
			}
		case after == "affected":
			issue.Why = "Newly reported on the candidate. The baseline cannot establish when it appeared."
		case after == "not_affected":
			issue.State, issue.Why = "not affected", "All required sources explicitly report the candidate as not affected. This does not prove patch efficacy."
		case target && before == "affected" && after == "fixed" && decision.fixed && len(a) == expected && sameClaims(a, c):
			issue.State, issue.Why = "remediated", "The approved vendor fix matches the exact package and stream. Every required source explicitly verifies the fix and the baseline recurs on restore."
		}
		if target && len(targets) == 1 {
			q.Classification = issue.State
		}
		if issue.State != "remediated" && (target || issue.State != "not affected") {
			q.hold("One or more vulnerability conclusions require review")
		}
		q.Findings = append(q.Findings, issue)
	}
	if len(targets) > 1 {
		q.Classification = "remediated"
		for _, issue := range q.Findings {
			if _, target := targets[issueKey{issue.Advisory, issue.Component}]; target && issue.State != "remediated" {
				q.Classification = "unverified"
			}
		}
	}
	slices.SortFunc(q.Findings, func(a, b conclusion) int {
		return cmp.Or(cmp.Compare(a.Advisory, b.Advisory), cmp.Compare(a.Component, b.Component))
	})
}

func sameClaims(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

type vendorDecision struct {
	CVE       string              `json:"cve"`
	Reference string              `json:"reference"`
	Scope     report.PackageScope `json:"package_scope"`
	Component string              `json:"component"`
	Installed string              `json:"affected_version"`
	Candidate string              `json:"candidate_version"`
	Path      string              `json:"fix_path"`
	Result    string              `json:"result"`
	Issued    time.Time           `json:"issued_at"`
	Expires   time.Time           `json:"expires_at"`
}

// Evidence is opened under the same private-directory rules as the lab.
// Untrusted names from reports are never used as paths.
type packet struct{ root *os.Root }

func (d packet) get(name string, limit int64) []byte {
	b, err := read(d.root, name, limit)
	if err != nil {
		return nil
	}
	return b
}
func (d packet) bound(name string, limit int64, pin string) []byte {
	b := d.get(name, limit)
	if len(b) == 0 || digest(b) != pin {
		return nil
	}
	return b
}
func (d packet) verify(name, pin string, out any) []byte {
	b := d.get(name+".json", 256<<10)
	if _, err := blobproof.VerifyPrivate(b, d.get(name+".pub", 4096), d.get(name+".bundle", 4096), nil, nil, pin); err != nil || json.Unmarshal(b, out, json.RejectUnknownMembers(true)) != nil {
		return nil
	}
	return b
}

func (d packet) software(phase string, s stageRecord, b *boot, eco, component, expected string) (map[string]string, error) {
	if b.ID != s.Boot || b.Before.Inventory != s.Inventory || s.Configuration != b.Before.Configuration || d.bound(phase+".controls", 1<<20, s.Controls) == nil || d.bound(phase+".configuration", 1<<20, s.Configuration) == nil {
		return nil, badTrial
	}
	return compareSBOM(d.bound(phase+".inventory", 4<<20, s.Inventory), d.bound(phase+".syft.json", 16<<20, s.SBOM), b, eco, component, expected)
}

func compareSBOM(raw, syft []byte, b *boot, eco, component, expected string) (map[string]string, error) {
	rows := strings.Split(string(raw), "\n")
	versions := map[string]string{}
	var others []string
	if len(raw) == 0 || digest(raw) != b.Before.Inventory || len(rows) != b.Before.Count || !slices.IsSorted(rows) {
		return nil, badTrial
	}
	for _, row := range rows {
		f := strings.Fields(row)
		if len(f) != 3 || eco == "deb" && f[2] != "ii" || eco == "rpm" && f[2] != "x86_64" && f[2] != "noarch" {
			return nil, badTrial
		}
		name := f[0]
		if eco == "deb" {
			name = strings.TrimSuffix(name, ":amd64")
		}
		if versions[name] != "" {
			return nil, badTrial
		}
		versions[name] = f[1]
		if name != component {
			others = append(others, row)
		}
	}
	if versions[component] != expected || digest([]byte(strings.Join(others, "\n"))) != b.Before.Others {
		return nil, badTrial
	}
	var sb struct {
		Schema struct {
			Version string `json:"version"`
		} `json:"schema"`
		Descriptor struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"descriptor"`
		Artifacts []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Type     string `json:"type"`
			Metadata struct {
				Architecture string `json:"architecture"`
			} `json:"metadata"`
		} `json:"artifacts"`
	}
	if json.Unmarshal(syft, &sb) != nil || sb.Schema.Version != "16.1.13" || sb.Descriptor.Name != "syft" || sb.Descriptor.Version != "1.57.2" || len(sb.Artifacts) != len(rows) {
		return nil, badTrial
	}
	seen := map[string]bool{}
	for _, a := range sb.Artifacts {
		arch := a.Metadata.Architecture
		if eco == "deb" && arch != "amd64" && arch != "all" || eco == "rpm" && arch != "x86_64" && arch != "noarch" {
			return nil, badTrial
		}
		if seen[a.Name] || a.Type != eco || a.Version == "" || versions[a.Name] != a.Version {
			return nil, badTrial
		}
		seen[a.Name] = true
	}
	return versions, nil
}

func (d packet) replay(p testPolicy, e evaluation, q *Qualification, scope report.PackageScope, now time.Time, v vendorDecision) error {
	t := q.Receipt.Trial
	guest := q.Receipt.Guest
	boots := []*boot{guest.Apply, guest.Post, guest.Recovery}
	var sets [3]observationSet
	previous := q.Receipt.Started
	engines := 0
	originals := map[string]bool{}
	for n, phase := range phaseNames {
		s := e.Phases[phase]
		software, err := d.software(phase, s, boots[n], scope.Ecosystem, t.Component, []string{t.Installed, t.Candidate, t.Installed}[n])
		if err != nil {
			return err
		}
		snapshot := d.bound(phase+".snapshot", 4<<20, s.Snapshot)
		portfolio, err := report.ReadVerifiedPortfolio(bytes.NewReader(snapshot), bytes.NewReader(d.get(phase+".sig", 64)), bytes.NewReader(d.get("scan.pem", 4096)), bytes.NewReader(d.bound("scan-coverage.json", 64<<10, p.Coverage)), "", now)
		if err != nil || portfolio.Authentication == nil || portfolio.Authentication.Gaps != 0 || portfolio.Totals.Assets != 1 || portfolio.Totals.Gaps != 0 || !portfolio.Captured.After(previous) || portfolio.Captured.After(q.Receipt.Finished) || len(portfolio.Coverage) == 0 || len(portfolio.Coverage) > 16 {
			return badTrial
		}
		previous = portfolio.Captured
		engines = len(portfolio.Coverage)
		for _, c := range portfolio.Coverage {
			if originals[c.SourceHash] || c.Asset != p.Target || c.App != p.Application || c.Kind != "host" || c.Status != "complete" || c.Version == "" || c.Feed == "" || !hash.MatchString(c.SourceHash) || d.bound("report-"+c.SourceHash, 4<<20, c.SourceHash) == nil {
				return badTrial
			}
			originals[c.SourceHash] = true
		}
		sets[n], err = claims(portfolio, software, scope)
		if err != nil {
			return err
		}
	}
	q.Evidence = &e
	q.Changed = []string{t.Component + " " + t.Installed + " → " + t.Candidate + " → " + t.Installed, "No other package changes in the retained OS inventory."}
	q.assessTests(p, e)
	q.classify(sets, engines, v.Result == "fixed", v.Result == "mitigated" && q.Application)
	q.State = "Validation failed"
	if !q.Recovery {
		q.State = "Quarantined"
	} else if len(q.Holds) == 0 {
		q.Ready = true
		q.State = "Ready for approval"
	}
	return nil
}

// Qualify is read-only. The operator supplies the policy through an independent
// trust channel. No credential or deployment action is available here.
func Qualify(dir, profile string) (Qualification, error) { return qualify(dir, profile, false) }

// PrepareReview builds an unsigned manifest for inspection by the independent
// assessor. Only Qualify can return a reviewable verdict. No signing key is
// loaded and no status or measurement is inferred from package installation.
func PrepareReview(dir, profile string) ([]byte, error) {
	q, err := qualify(dir, profile, true)
	if err != nil {
		return nil, err
	}
	return json.Marshal(q.Evidence)
}

func (d packet) draft(p testPolicy, r Receipt, policy, receipt []byte, now time.Time) (evaluation, error) {
	e := evaluation{Schema: "krino.validation/v1", Policy: digest(policy), Receipt: digest(receipt), Assessor: p.Assessor, Issued: now, Expires: r.Started.Add(24 * time.Hour), Phases: map[string]stageRecord{}}
	for _, name := range phaseNames {
		var tests struct {
			Boot  string                 `json:"boot"`
			Tests map[string]measurement `json:"tests"`
		}
		if json.Unmarshal(d.get(name+".tests.json", 64<<10), &tests, json.RejectUnknownMembers(true)) != nil || len(tests.Tests) == 0 {
			return evaluation{}, badTrial
		}
		e.Phases[name] = stageRecord{Boot: tests.Boot, Snapshot: digest(d.get(name+".snapshot", 4<<20)), SBOM: digest(d.get(name+".syft.json", 16<<20)), Inventory: digest(d.get(name+".inventory", 4<<20)), Controls: digest(d.get(name+".controls", 1<<20)), Configuration: digest(d.get(name+".configuration", 1<<20)), Tests: tests.Tests}
	}
	return e, nil
}

func qualify(dir, profile string, draft bool) (result Qualification, err error) {
	raw, err := fileguard.Read(profile, 64<<10, true)
	var p testPolicy
	if err != nil || json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil || !p.valid() {
		return result, badTrial
	}
	root, err := fileguard.LocalRoot(dir, true)
	if err != nil {
		return result, badTrial
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	d := packet{root}
	var r Receipt
	var e evaluation
	now := time.Now().UTC()
	receipt := d.verify("receipt", p.Worker, &r)
	if receipt == nil {
		return result, badTrial
	}
	if draft {
		e, err = d.draft(p, r, raw, receipt, now)
		if err != nil {
			return result, badTrial
		}
	} else if d.verify("qualification", p.Reviewer, &e) == nil {
		return result, badTrial
	}
	if e.Schema != "krino.validation/v1" || e.Assessor != p.Assessor || e.Policy != digest(raw) || e.Receipt != digest(receipt) || len(e.Phases) != 3 || e.Issued.Before(r.Finished) || e.Issued.After(now) || !now.Before(e.Expires) || e.Expires.Sub(r.Started) > 24*time.Hour {
		return result, badTrial
	}
	i, a, plan, err := authorize(root, r.Started)
	if err != nil || a.Schema != "krino.guest-lab/v1" || p.Permit != digest(plan) || r.Permit != p.Permit || i.Tenant != p.Tenant || i.Target != p.Target || !r.Started.Add(23*time.Minute+5*time.Second).Before(a.Expires) || !r.Finished.Before(a.Expires) || !r.Finished.After(r.Started) || r.Finished.Sub(r.Started) > 23*time.Minute || !reflect.DeepEqual(r.Trial, approvedTrial(i, a)) || r.Trial == nil || r.State != "guest_rehearsed" || !slices.Equal(r.Checks, guestChecks) || !r.Guest.consistent() {
		return result, badTrial
	}
	pub, err := hex.DecodeString(i.Authority)
	if err != nil {
		return result, badTrial
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pub))
	producer, _ := pem.Decode(d.get("producer.pem", 4096))
	scanner, _ := pem.Decode(d.get("scan.pem", 4096))
	if err != nil || producer == nil || scanner == nil || bytes.Equal(scanner.Bytes, producer.Bytes) || bytes.Equal(scanner.Bytes, der) || r.Trial.Link != nil && r.Trial.Link.App != p.Application {
		return result, badTrial
	}
	t := r.Trial
	var v vendorDecision
	if json.Unmarshal(d.bound("vendor.json", 8192, p.Vendor), &v, json.RejectUnknownMembers(true)) != nil || v.CVE != t.Advisory || v.Reference != t.Reference || v.Scope != a.Plan.Scope || v.Component != t.Component || v.Installed != t.Installed || v.Candidate != t.Candidate || v.Path != t.Fix || v.Issued.IsZero() || v.Issued.After(r.Started) || !now.Before(v.Expires) || !slices.Contains([]string{"fixed", "mitigated", "unknown"}, v.Result) {
		return result, badTrial
	}
	q := Qualification{Receipt: r, ExecutorKey: p.Worker, AssessorKey: p.Reviewer}
	if err = d.replay(p, e, &q, v.Scope, now, v); err != nil {
		return result, err
	}
	if draft {
		return Qualification{Evidence: q.Evidence}, nil
	}
	return q, nil
}

// InspectGuest only shows provider observations. Even a successful provider
// run has no independently verified outcome without a signed validation.
func InspectGuest(path string) (Qualification, error) {
	raw, err := fileguard.Read(path, 8192, true)
	var o observation
	if err != nil || json.Unmarshal(raw, &o, json.RejectUnknownMembers(true)) != nil || !hash.MatchString(o.Request) || o.Guest == nil {
		return Qualification{}, badTrial
	}
	q := Qualification{State: "Quarantined", Classification: "unverified", Receipt: Receipt{Permit: o.Request, Guest: o.Guest, State: o.State, Checks: o.Completed}}
	if o.State == "guest_rehearsed" && slices.Equal(o.Completed, guestChecks) && o.Guest.consistent() {
		q.State = "Package update successful"
	}
	q.hold("Provider observations only. Independent validation and security reassessment are missing.")
	return q, nil
}
