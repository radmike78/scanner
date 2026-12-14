package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func practiceFixture(t *testing.T, profile string) *Portfolio {
	t.Helper()
	raw, err := ConfigurationSnapshot(sample(t, "practices"), profile)
	if err != nil {
		t.Fatal(err)
	}
	return readSample(t, raw, "")
}
func practiceByID(t *testing.T, p *Portfolio, id, asset string) PracticeResult {
	t.Helper()
	for _, r := range p.Practices.Results {
		if r.Rule.ID == id && r.Asset == asset {
			return r
		}
	}
	t.Fatal("missing result", id, asset)
	return PracticeResult{}
}

func TestPracticeCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, rule := range catalog() {
		if seen[rule.ID] || rule.ID == "" || rule.Revision == "" || rule.Title == "" || rule.Description == "" || rule.Action == "" || rule.Impact == "" || rule.Consequence == "" || rule.Mapping == "" || rule.Exception == "" || rule.Verify == "" || rule.Source.Publisher == "" || !strings.HasPrefix(rule.Source.Reference, "https://") || len(rule.Source.Revision) < 64 {
			t.Fatal("incomplete definition", rule.ID)
		}
		seen[rule.ID] = true
		for _, tech := range rule.Technologies {
			target := practiceTarget{Configuration: Configuration{Values: map[string]string{}, Criticality: rule.Criticality, Architecture: rule.Architecture, Environment: rule.Environment}}
			if rule.MinMajor > 0 {
				target.Version = fmt.Sprint(rule.MinMajor)
			}
			if tech == "openshift" || tech == "openshift_virtualization" {
				target.Version = "4.18.0"
			}
			if rule.When != "" {
				target.Values[rule.When] = "false"
				if got := target.check(rule, time.Now(), nil).Status; got != "not_applicable" {
					t.Fatal(rule.ID, got)
				}
				target.Values[rule.When] = "true"
			}
			if rule.Expect == "manual" {
				continue
			}
			if got := target.check(rule, time.Now(), nil).Status; got != "insufficient_evidence" {
				t.Fatal(rule.ID, "missing", got)
			}
			if rule.Expect != "true" && rule.Expect != "false" {
				continue
			}
			target.Values[rule.Evidence] = rule.Expect
			if got := target.check(rule, time.Now(), nil).Status; got != "pass" {
				t.Fatal(rule.ID, "positive", got)
			}
			target.Values[rule.Evidence] = fmt.Sprint(rule.Expect != "true")
			if got := target.check(rule, time.Now(), nil).Status; got != "fail" && got != "warning" {
				t.Fatal(rule.ID, "negative", got)
			}
			target.Values[rule.Evidence] = "error"
			if got := target.check(rule, time.Now(), nil).Status; got != "assessment_error" {
				t.Fatal(rule.ID, got)
			}
		}
	}
}
func TestPracticeOutcomesAndExports(t *testing.T) {
	p := practiceFixture(t, "")
	if p.Totals.Instances != 0 || p.Totals.Gaps != 4 || len(p.Practices.Results) != 18 || p.Practices.Totals["manual_verification_required"] != 1 {
		t.Fatal(p.Totals, p.Practices.Totals)
	}
	for _, item := range []struct{ rule, asset, state string }{
		{"KR-PG-1", "orders-db", "not_applicable"}, {"KR-PG-2", "orders-db", "fail"}, {"KR-DB-1", "orders-db", "warning"},
		{"KR-PG-1", "checkout-db", "fail"}, {"KR-PG-2", "checkout-db", "pass"}, {"KR-PG-1", "warehouse-db", "pass"},
		{"KR-GRC-1", "orders-service", "manual_verification_required"},
	} {
		if r := practiceByID(t, p, item.rule, item.asset); r.Status != item.state {
			t.Fatal(item, r.Status)
		}
	}
	if p.Practices.Actions[0].Assets[0] != "checkout-db" || len(p.Practices.Actions[0].Apps) != 2 {
		t.Fatal(p.Practices.Actions)
	}
	for _, f := range []string{"html", "csv", "json", "sarif"} {
		v := export(t, p, f)
		for _, term := range []string{"KR-PG-2", "Upstream support ended", "Database team", "KR-DB-1"} {
			if !strings.Contains(v, term) {
				t.Fatal("missing", term, f)
			}
		}
		if strings.Contains(v, "cvss") {
			t.Fatal("invented score", f)
		}
	}
	scoped := practiceFixture(t, "recovery")
	if scoped.Practices.Totals["not_assessed"] != 15 || len(scoped.Practices.Actions) != 1 {
		t.Fatal(scoped.Practices.Totals)
	}
	raw, _ := ConfigurationSnapshot(sample(t, "practices"), "")
	filtered := readSample(t, raw, "Billing")
	if strings.Contains(export(t, filtered, "json"), "checkout-db") {
		t.Fatal("scope leak")
	}
	for _, bad := range []string{
		strings.Replace(string(sample(t, "practices")), "true", "1;exec", 1),
		strings.Replace(string(sample(t, "practices")), "\"version\":", "\"approved_exception\":", 1),
		strings.Replace(string(sample(t, "practices")), "\"version\":", "\"version\":\"12\",\"version\":", 1),
	} {
		if _, e := ConfigurationSnapshot([]byte(bad), ""); e == nil {
			t.Fatal("accepted untrusted content")
		}
	}
	if _, e := ConfigurationSnapshot(sample(t, "practices"), "typo"); e == nil {
		t.Fatal("invalid profile")
	}
}
func TestPracticeVersionAndDrift(t *testing.T) {
	p := practiceFixture(t, "")
	r := practiceByID(t, p, "KR-PG-2", "orders-db").Rule
	item := p.targets["orders-db"]
	for _, tc := range []struct{ v, day, status string }{
		{"14", "2026-11-12", "pass"}, {"14.23", "2026-11-13", "fail"}, {"20", "2026-12-01", "manual_verification_required"},
		{"17.abc", "2026-12-01", "assessment_error"}, {"", "2026-12-01", "insufficient_evidence"}} {
		item.Values["version"] = tc.v
		at, _ := time.Parse(time.DateOnly, tc.day)
		if got := item.check(r, at, nil).Status; got != tc.status {
			t.Fatal(tc, got)
		}
	}
	for _, rule := range catalog() {
		if rule.ID != "KR-GPU-1" {
			continue
		}
		for _, tc := range []struct{ cuda, driver, status string }{
			{"12.2", "524", "warning"}, {"12.2", "525", "pass"}, {"13", "579.4", "warning"}, {"13", "580", "pass"}, {"11.0", "550", "manual_verification_required"}, {"12.1", "", "insufficient_evidence"}} {
			item.Values["cuda"], item.Values["driver"] = tc.cuda, tc.driver
			if got := item.check(rule, p.Captured, nil).Status; got != tc.status {
				t.Fatal(tc, got)
			}
		}
	}
	original := practiceFixture(t, "")
	current := practiceFixture(t, "")
	current.Captured = current.Captured.Add(time.Hour)
	current.targets["orders-db"].Values["restore_tested"] = "true"
	current.targets["checkout-db"].Values["restore_tested"] = "unknown"
	rules := catalog()
	for i := range rules {
		if rules[i].ID == "KR-PG-2" {
			rules[i].Revision = "2"
		}
	}
	var err error
	current.Practices, err = current.evaluatePractices(rules, nil)
	if err != nil || current.Compare(original) != nil {
		t.Fatal("comparison")
	}
	data := export(t, current, "json")
	if strings.Count(data, "observed_resolved") != 1 || strings.Count(data, "rule_changed") != 3 {
		t.Fatal("unverified closure or lost revision")
	}
}
func TestApprovedPackScopeAndConflicts(t *testing.T) {
	p := practiceFixture(t, "")
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := p.Captured.Add(time.Hour)
	template := practiceByID(t, p, "KR-DB-1", "checkout-db").Rule
	template.ID = "org.restore"
	template.Architecture = "amd64"
	template.Source = Guidance{"Organization", "Policy 7", "1"}
	pack := practicePack{Schema: "krino.practice-pack/v1", Revision: "1", Snapshot: p.Digest, Reviewer: "board", License: "customer-approval", Starts: p.Captured, Expires: now.Add(time.Hour), Rules: []PracticeRule{template}}
	apply := func(portfolio *Portfolio, doc practicePack, at time.Time, tamper bool) error {
		raw, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		signature := ed25519.Sign(private, raw)
		if tamper {
			signature[0] ^= 1
		}
		return portfolio.ApplyPracticePack(bytes.NewReader(raw), bytes.NewReader(signature), bytes.NewReader(key), at)
	}
	if apply(p, pack, now, true) == nil || apply(p, pack, pack.Expires, false) == nil || p.Practices.Approval != nil {
		t.Fatal("invalid approval")
	}
	if err := apply(p, pack, now, false); err != nil {
		t.Fatal(err)
	}
	if g := p.Practices.Actions[0]; len(g.Assets) != 2 || len(g.Rules) != 2 {
		t.Fatal("duplicate or lost reference", g)
	}
	pack.Rules[0].Expect = "false"
	conflict := practiceFixture(t, "")
	if apply(conflict, pack, now, false) != nil || !practiceByID(t, conflict, "KR-DB-1", "orders-db").Conflict {
		t.Fatal("undetected conflict")
	}
	for _, action := range conflict.Practices.Actions {
		if action.Action == template.Action {
			t.Fatal("conflicting plan")
		}
	}
	pack.Rules = nil
	pack.Exceptions = []practiceException{{Asset: "orders-db", Rule: "KR-DB-1", Revision: "1", Control: "Isolated replica", Reference: strings.Repeat("a", 64)}}
	exception := practiceFixture(t, "")
	pack.Snapshot = strings.Repeat("b", 64)
	if apply(exception, pack, now, false) == nil {
		t.Fatal("cross-snapshot exception")
	}
	pack.Snapshot = p.Digest
	pack.Exceptions[0].Revision = "2"
	if apply(exception, pack, now, false) == nil {
		t.Fatal("wrong revision")
	}
	pack.Exceptions[0].Revision = "1"
	if apply(exception, pack, now, false) != nil || practiceByID(t, exception, "KR-DB-1", "orders-db").Status != "approved_exception" || practiceByID(t, exception, "KR-DB-1", "checkout-db").Status != "warning" {
		t.Fatal("exception scope")
	}
}

func TestParallelPracticeOrder(t *testing.T) {
	s := snapshot{Schema: "krino.snapshot/v1", Captured: time.Now().UTC()}
	for i := 0; i < 200; i++ {
		s.Assets = append(s.Assets, workload{App: "test", Kind: "kubernetes", ID: fmt.Sprint(i), Expected: []string{"inventory"}})
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	p := readSample(t, data, "")
	if len(p.Practices.Results) != 1800 || export(t, p, "json") != export(t, readSample(t, data, ""), "json") {
		t.Fatal("non-deterministic parallel evaluation")
	}
}

func TestOSAndWorkloadApplicability(t *testing.T) {
	for _, tc := range []struct{ kind, v, day, state string }{
		{"ubuntu_standard", "22.04", "2027-04-01", "pass"}, {"ubuntu_standard", "22.04", "2027-05-31", "manual_verification_required"},
		{"ubuntu_standard", "22.04.1", "2027-06-01", "fail"}, {"debian_lts", "11", "2026-08-31", "pass"}, {"debian_lts", "11.2", "2026-09-01", "fail"},
		{"windows_extended", "2016", "2027-01-13", "manual_verification_required"}, {"windows_extended", "2016", "2027-01-14", "fail"},
	} {
		at, _ := time.Parse(time.DateOnly, tc.day)
		if status, _ := lifecycle(PracticeRule{Expect: tc.kind}, tc.v, at); status != tc.state {
			t.Fatal(tc, status)
		}
	}
	for _, raw := range []string{
		`{"schema":"krino.snapshot/v1","captured_at":"2026-12-12T12:00:00Z","assets":[{"id":"a","kind":"kubernetes","application":"a","configuration":{"values":{"host_access":"false"}},"posture":{"kubernetes":{"host_access":true}},"expected":["scanner"],"runs":[]}]}`,
		`{"schema":"krino.snapshot/v1","assessment_profile":["vendor","vendor"],"captured_at":"2026-12-12T12:00:00Z","assets":[{"id":"a","kind":"postgresql","application":"a","expected":["scanner"],"runs":[]}]}`,
	} {
		if _, err := ReadPortfolio(strings.NewReader(raw), false, ""); err == nil {
			t.Fatal("ambiguous configuration accepted")
		}
	}
	raw, err := collectTest(collectionInput())
	if err != nil {
		t.Fatal(err)
	}
	p := readSample(t, raw, "")
	for _, v := range []struct{ asset, id, state string }{
		{"a", "KR-K8S-1", "fail"}, {"a", "KR-K8S-2", "warning"}, {"a", "KR-K8S-3", "warning"}, {"b", "KR-OCP-1", "insufficient_evidence"}, {"d", "KR-AI-1", "fail"}, {"d", "KR-GPU-1", "manual_verification_required"},
	} {
		if got := practiceByID(t, p, v.id, v.asset); got.Status != v.state {
			t.Fatal(v, got.Status)
		}
	}
}

func TestPracticePresentationBoundaries(t *testing.T) {
	data := strings.ReplaceAll(string(sample(t, "practices")), "Database team", "=BAD()<script>alert(1)</script>")
	raw, err := ConfigurationSnapshot([]byte(data), "")
	if err != nil {
		t.Fatal(err)
	}
	p := readSample(t, raw, "")
	if strings.Contains(export(t, p, "html"), "<script>") || !strings.Contains(export(t, p, "csv"), "'=BAD()") {
		t.Fatal("unsafe rendering")
	}
}

func TestPodRequestDeclarations(t *testing.T) {
	for _, tc := range []struct {
		raw             string
		positive, known bool
	}{
		{"128Mi", true, true}, {"0.5", true, true}, {"500m", true, true}, {".1", true, true},
		{"", false, true}, {"0", false, true}, {"0.0Gi", false, true}, {"-1", false, false},
		{"1e3", false, false}, {"500mb", false, false}, {"1;false", false, false}, {strings.Repeat("9", 65), false, false},
	} {
		if p, k := positiveRequest(tc.raw); p != tc.positive || k != tc.known {
			t.Fatal(tc, p, k)
		}
	}
	for quantity, state := range map[string]string{"500m": "pass", "0": "warning", "1e3": "insufficient_evidence"} {
		input := strings.ReplaceAll(collectionInput(), `"image":"local:v1"`, `"image":"local:v1","resources":{"requests":{"cpu":"`+quantity+`","memory":"64Mi"}}`)
		raw, err := collectTest(input)
		if err != nil {
			t.Fatal(err)
		}
		if got := practiceByID(t, readSample(t, raw, ""), "KR-K8S-3", "a"); got.Status != state {
			t.Fatal(quantity, got.Status)
		}
	}
}
