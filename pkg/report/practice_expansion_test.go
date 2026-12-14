package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCatalogHistory(t *testing.T) {
	p := practiceFixture(t, "")
	for _, v := range []struct {
		version, digest string
		rows            int
	}{
		{legacyCatalog, "92009df6d0f5cf68f169082e7456a505e6fedb2162cde5c045be8a3bfe5fe96a", 15},
		{practiceVersion, "919efc51b5f687289b5c18c33237ca4ac0b9d332260d104d4e2ea10a78ddd79a", 18},
	} {
		var out bytes.Buffer
		if err := WritePracticeCatalog(&out, v.version); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(out.Bytes())) != v.digest {
			t.Fatal("catalog changed in place", v.version)
		}
		if p.ReplayPractices(v.version) != nil || p.Practices.CatalogHash != v.digest || p.Practices.Archived != (v.version == legacyCatalog) || len(p.Practices.Results) != v.rows {
			t.Fatal("replay mismatch", v.version)
		}
	}
	if p.ReplayPractices("older") == nil {
		t.Fatal("unrecognized catalog accepted")
	}
	raw, err := ConfigurationProfile(sample(t, "practices"), "recovery", "postgresql")
	if err != nil {
		t.Fatal(err)
	}
	scoped := readSample(t, raw, "")
	if scoped.Practices.Technology != "postgresql" || practiceByID(t, scoped, "KR-GRC-1", "orders-service").Status != "not_assessed" || len(scoped.Practices.Actions) != 1 {
		t.Fatal("profile scope")
	}
	if _, err := ConfigurationProfile(sample(t, "practices"), "", "postgres"); err == nil {
		t.Fatal("unknown profile")
	}
}

func TestIndependentPracticeConfirmation(t *testing.T) {
	producer, reviewer := newSignedFixture(t), newSignedFixture(t)
	a := &producer.snapshot.Assets[0]
	a.Configuration = &Configuration{Values: map[string]string{"linux_image": "true", "default_root": "true"}, Attested: []string{"default_root"}}
	p, err := producer.verify(t, "")
	if err != nil {
		t.Fatal(err)
	}
	item := practiceByID(t, p, "KR-OCI-2", a.ID)
	if item.EvidenceClass != "Human attestation" || item.Status != "warning" {
		t.Fatal(item)
	}
	proof := verification{Asset: a.ID, Rule: item.Rule.ID, Revision: item.Rule.Revision, Observed: item.Observed, Reference: strings.Repeat("e", 64)}
	doc := practicePack{Schema: "krino.practice-pack/v1", Revision: "2", Reviewer: "Board", License: "Approved", Starts: producer.now, Expires: producer.now.Add(time.Hour), CatalogHash: p.Practices.CatalogHash, Snapshot: p.Digest, Verifications: []verification{proof}}
	apply := func(portfolio *Portfolio, signer signedFixture, at time.Time) error {
		raw := fixtureBytes(t, doc)
		return portfolio.ApplyPracticePack(bytes.NewReader(raw), bytes.NewReader(ed25519.Sign(signer.private, raw)), bytes.NewReader(signer.public), at)
	}
	unsigned := readSample(t, fixtureBytes(t, producer.snapshot), "")
	if apply(unsigned, reviewer, producer.now) == nil || apply(p, producer, producer.now) == nil || apply(p, reviewer, p.Authentication.ValidUntil) == nil {
		t.Fatal("missing signer separation or freshness")
	}
	for _, bad := range []func(){
		func() { doc.Verifications[0].Observed = "false" },
		func() { doc.Verifications[0].Revision = "2" },
		func() { doc.Verifications[0].Asset = "other" },
		func() { doc.Verifications[0].Reference = p.Digest },
		func() { doc.Verifications = []verification{proof, proof} },
		func() { doc.CatalogHash = strings.Repeat("0", 64) },
		func() { doc.Snapshot = "" }} {
		bad()
		if apply(p, reviewer, producer.now) == nil || p.Practices.Approval != nil {
			t.Fatal("unbound signed confirmation")
		}
		doc.Verifications = []verification{proof}
		doc.CatalogHash = p.Practices.CatalogHash
		doc.Snapshot = p.Digest
	}
	if err := apply(p, reviewer, producer.now); err != nil {
		t.Fatal(err)
	}
	item = practiceByID(t, p, "KR-OCI-2", a.ID)
	if item.Verification != proof.Reference || item.Status != "warning" || !strings.Contains(item.EvidenceClass, "Independent signer") || p.ReplayPractices(legacyCatalog) == nil {
		t.Fatal("lost evidence or mutable approval")
	}
}

func TestInfrastructureProjection(t *testing.T) {
	for _, tc := range []struct{ format, body, version, rule, status string }{
		{"vsphere", `{"dasConfig":{"enabled":true,"admissionControlEnabled":false}}`, "8.0.3", "KR-VSP-1", "warning"},
		{"vsphere", `{"dasConfig":{"enabled":true}}`, "8", "KR-VSP-1", "insufficient_evidence"},
		{"vsphere", `{"toolsVersionStatus2":"guestToolsBlacklisted"}`, "7", "KR-VSP-2", "fail"},
		{"vsphere", `{"toolsVersionStatus2":"guestToolsSupportedOld"}`, "9", "KR-VSP-2", "pass"},
		{"vsphere", `{"toolsVersionStatus2":"guestToolsNeedUpgrade"}`, "8", "KR-VSP-2", "manual_verification_required"},
		{"vsphere", `{"toolsVersionStatus2":"guestToolsTooNew"}`, "10", "KR-VSP-2", "not_applicable"},
		{"oci-config", `{"architecture":"amd64","os":"linux","config":{"User":"0:99","Env":["private"]}}`, "", "KR-OCI-2", "warning"},
		{"oci-config", `{"architecture":"amd64","os":"linux","config":{"User":"1000:0"}}`, "", "KR-OCI-2", "pass"},
		{"oci-config", `{"architecture":"amd64","os":"linux","config":{"User":"app"}}`, "", "KR-OCI-2", "manual_verification_required"},
		{"oci-config", `{"architecture":"amd64","os":"linux","config":{}}`, "", "KR-OCI-2", "insufficient_evidence"},
		{"oci-config", `{"architecture":"amd64","os":"windows","config":{"User":"0"}}`, "", "KR-OCI-2", "not_applicable"},
	} {
		raw, err := InfrastructureSnapshot([]byte(tc.body), tc.format, "asset", "app", tc.version, time.Now().UTC())
		if err != nil || bytes.Contains(raw, []byte("private")) {
			t.Fatal(tc, err)
		}
		p := readSample(t, raw, "")
		r := practiceByID(t, p, tc.rule, "asset")
		if r.Status != tc.status || !strings.Contains(r.Origin, fmt.Sprintf("%x", sha256.Sum256([]byte(tc.body)))) || p.Totals.Gaps != 1 {
			t.Fatal(tc, r.Status, r.Origin)
		}
	}
	for _, raw := range []string{`{}`, `{"dasConfig":{},"independent":true}`, `{"dasConfig":{"enabled":true,"enabled":false}}`} {
		if _, err := InfrastructureSnapshot([]byte(raw), "vsphere", "asset", "app", "8", time.Now()); err == nil {
			t.Fatal(raw)
		}
	}
}

func TestPodDeclarationAggregation(t *testing.T) {
	for _, tc := range []struct{ extra, nonroot, caps, ro string }{
		{`"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"],"add":["NET_BIND_SERVICE"]}`, "true", "true", "true"},
		{`"runAsNonRoot":false,"readOnlyRootFilesystem":false,"capabilities":{"drop":["ALL"],"add":["OTHER"]}`, "false", "false", "false"},
		{`"runAsNonRoot":true`, "true", "", ""},
	} {
		input := strings.ReplaceAll(collectionInput(), `"spec":{"containers"`, `"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true},"containers"`)
		input = strings.ReplaceAll(input, `"image":"local:v1"`, `"image":"local:v1","securityContext":{"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}}`)
		input = strings.ReplaceAll(input, `"privileged":true`, tc.extra)
		raw, err := collectTest(input)
		if err != nil {
			t.Fatal(err)
		}
		p := readSample(t, raw, "")
		v := p.targets["a"].Values
		if v["non_root"] != tc.nonroot || v["cap_limit"] != tc.caps || v["read_only_root"] != tc.ro || v["token_automount"] != "false" {
			t.Fatal(tc, v)
		}
	}
}

func TestMeasuredThresholds(t *testing.T) {
	for _, rule := range catalog() {
		cases := map[string]map[string]string{
			"KR-AOS-1": {"4": "fail", "5": "pass", "6": "pass", "5.0": "assessment_error"},
			"KR-NKP-1": {"0": "pass", "2": "pass", "3": "warning", "false": "assessment_error"},
			"KR-LIN-1": {"0": "warning", "1": "warning", "2": "pass", "3": "assessment_error"},
		}[rule.ID]
		for value, want := range cases {
			target := practiceTarget{Configuration: Configuration{Version: "2.14", Values: map[string]string{rule.When: "true", rule.Evidence: value}}}
			if got := target.check(rule, time.Now(), nil).Status; got != want {
				t.Fatal(rule.ID, value, got)
			}
		}
	}
}

// Each new predicate has an explicit negative witness. Keep expectations
// separate from catalog defaults so accidentally inverted predicates fail.
func TestExpansionDecisionsAndExceptions(t *testing.T) {
	failures := map[string]string{
		"CTR-5": "false", "OCI-2": "true", "K8S-6": "false", "K8S-7": "false", "K8S-8": "true",
		"OCP-3": "false", "OCP-4": "true", "OCP-5": "false", "LIN-1": "1", "LIN-2": "false",
		"VSP-1": "false", "VSP-2": "true", "ESX-1": "false", "VC-1": "false",
		"AOS-1": "4", "NKP-1": "3", "AHV-1": "false", "PC-1": "false", "PG-4": "false", "AD-2": "false",
		"GPU-2": "false", "AWS-2": "false", "AZ-2": "false", "GCP-2": "false", "CI-2": "false", "NET-2": "false",
	}
	reviewer := newSignedFixture(t)
	for _, rule := range catalog()[len(practiceRules(false)):] {
		t.Run(rule.ID, func(t *testing.T) {
			key := strings.TrimPrefix(rule.ID, "KR-")
			value, ok := failures[key]
			if !ok {
				t.Fatal("missing expected result")
			}
			c := Configuration{Values: map[string]string{rule.Evidence: value}, Environment: rule.Environment, Criticality: rule.Criticality}
			if rule.MinMajor > 0 {
				c.Version = fmt.Sprint(rule.MinMajor)
			}
			if strings.HasPrefix(key, "OCP-") {
				c.Version = "4.18.1"
			}
			if rule.When != "" {
				c.Values[rule.When] = "true"
			}
			doc := snapshot{Schema: "krino.snapshot/v1", Captured: reviewer.now, Assets: []workload{{ID: "node", App: "lab", Kind: rule.Technologies[0], Configuration: &c, Expected: []string{"inventory"}}}}
			p := readSample(t, fixtureBytes(t, doc), "")
			check := practiceByID(t, p, rule.ID, "node")
			want := "warning"
			switch key {
			case "K8S-6", "K8S-7", "OCP-3", "VSP-2", "AOS-1", "PG-4":
				want = "fail"
			}
			if check.Status != want {
				t.Fatal(check.Status, want)
			}
			if rule.MinMajor > 0 {
				x := p.targets["node"]
				for _, n := range []int{rule.MinMajor - 1, rule.MaxMajor + 1} {
					x.Version = fmt.Sprint(n)
					if got := x.check(rule, reviewer.now, nil).Status; got != "not_applicable" {
						t.Fatal("version", n, got)
					}
				}
				if strings.HasPrefix(key, "OCP-") {
					x.Version = "4.19"
					if x.check(rule, reviewer.now, nil).Status != "manual_verification_required" {
						t.Fatal("unknown minor")
					}
				}
			}
			pack := practicePack{Schema: "krino.practice-pack/v1", CatalogHash: p.Practices.CatalogHash, Snapshot: p.Digest, Reviewer: "test", Revision: "1", License: "test", Starts: reviewer.now, Expires: reviewer.now.Add(time.Hour), Exceptions: []practiceException{{Asset: "node", Rule: rule.ID, Revision: rule.Revision, Control: "isolated test", Reference: strings.Repeat("a", 64)}}}
			raw := fixtureBytes(t, pack)
			apply := func(at time.Time) error {
				return p.ApplyPracticePack(bytes.NewReader(raw), bytes.NewReader(ed25519.Sign(reviewer.private, raw)), bytes.NewReader(reviewer.public), at)
			}
			if apply(pack.Expires) == nil || apply(pack.Starts) != nil || practiceByID(t, p, rule.ID, "node").Status != "approved_exception" {
				t.Fatal("exception boundary")
			}
		})
	}
}
