package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

func TestAssessmentInputs(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ format, doc string }{
		{"dpkg-status", "Package: toolkit\nArchitecture: amd64\nVersion: 1.1\nStatus: install ok installed\nDescription: secret-text\n\n"},
		{"dpkg-query", "toolkit:amd64\t1.1\tinstalled\tok\n"},
		{"rpm-query", "toolkit:x86_64\t0:1.1-2\n"},
		{"windows-dism", `[{"PackageName":"Package~123456789abcdef0~amd64~~1.2.3","PackageState":"Installed"}]`},
		{"pod", `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"dev","uid":"p","creationTimestamp":"2026-12-10T09:00:00Z"},"spec":{"containers":[{"image":"local:v1","env":[{"value":"secret-text"}]}]}}`},
		{"guest", `{"platform":"vmware","source":"vcenter","id":"vm-1","object":{"vm":"vm-1","name":"secret-text"},"os":"linux","release":"9","installed":[{"name":"toolkit","version":"1"}]}`},
		{"inference", `{"accelerators":[{"model":"A","driver":"1","cuda":"12"}],"public":true,"authentication":false,"tls":false}`},
		{"xccdf", `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><target>lab</target><rule-result idref="r"><result>fail</result></rule-result></TestResult>`},
	} {
		t.Run(tc.format, func(t *testing.T) {
			s := submission{Format: tc.format, Data: []byte(tc.doc), Asset: "lab", Source: "local", Application: "catalog", Captured: now}
			raw, _ := json.Marshal(s)
			req, err := prepare(raw, now)
			if err != nil {
				t.Fatal(err)
			}
			p, err := report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
			if err != nil || p.Totals.Gaps != 1 || len(p.Checks) == 0 || len(p.Findings) != 0 || bytes.Contains(req.Source, []byte("secret-text")) {
				t.Fatal("invalid projection")
			}
			if _, err = prepare(raw, now.Add(-time.Second)); err == nil {
				t.Fatal("future record accepted")
			}
		})
	}
	for format, path := range map[string]string{"snapshot": "coordination", "results": "results", "bundle": "example-bundle"} {
		data, err := os.ReadFile("../../testdata/" + path + ".json")
		if err != nil {
			t.Fatal(err)
		}
		in, _ := json.Marshal(submission{Format: format, Data: data})
		if _, err = prepare(in, now); err != nil {
			t.Fatal(format, err)
		}
	}
}

func TestAssessmentRefusals(t *testing.T) {
	now := time.Now().UTC()
	for _, doc := range []string{"xx:amd64\t1.1\tpending\tok\n", "xx:amd64\t1.1\tinstalled\tok\nxx:amd64\t1.1\tinstalled\tok\n", strings.Repeat("a", maxFile+1)} {
		raw, _ := json.Marshal(submission{Format: "dpkg-query", Source: "linux", Asset: "lab", Application: "Test", Captured: now, Data: []byte(doc)})
		if _, err := prepare(raw, now); err == nil {
			t.Fatal("unsafe export accepted")
		}
	}
	for _, doc := range []string{`{"format":"results","url":"https://invalid.example"}`, `{"format":"snapshot","format":"bundle"}`} {
		if _, err := prepare([]byte(doc), now); err == nil {
			t.Fatal("invalid fields accepted")
		}
	}
}

func TestAdmittedPodProfiles(t *testing.T) {
	now := time.Now().UTC()
	pod := []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"dev","uid":"x","creationTimestamp":"2025-01-01T00:00:00Z"},"spec":{"containers":[{"image":"app","securityContext":{"capabilities":{"drop":["ALL"],"add":["OTHER"]}}}]}}`)
	for _, tc := range []struct{ format, profile, rule string }{{"pod", "restricted-linux-1.22+", "KR-K8S-7"}, {"openshift", "restricted-v2-4.18", "KR-OCP-3"}} {
		s := submission{Data: pod, Format: tc.format, Admission: tc.profile, Asset: "x", Application: "app", Source: "east", Captured: now}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		req, err := prepare(raw, now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range p.Practices.Results {
			if r.Rule.ID == tc.rule {
				found = r.Status == "fail" && strings.Contains(r.Context, "Applicability attested") && r.EvidenceClass == "Imported observation"
			}
		}
		if !found {
			t.Fatal(tc)
		}
		s.Admission = "unsafe"
		raw, err = json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = prepare(raw, now); err == nil {
			t.Fatal("accepted unknown admission")
		}
	}
}

func TestGuidedProfileBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	data, err := os.ReadFile("../../testdata/practices.json")
	if err != nil {
		t.Fatal(err)
	}
	s := submission{Format: "configuration", Technology: "postgresql", Data: data, Scope: "practices"}
	submit := func(s submission) (*report.Portfolio, error) {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		req, err := prepare(raw, now)
		if err != nil {
			return nil, err
		}
		return report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
	}
	p, err := submit(s)
	if err != nil || p.Practices.Technology != "postgresql" || p.Totals.Gaps != 4 {
		t.Fatal(err)
	}
	var recovery, hardening bool
	for _, r := range p.Practices.Results {
		if r.Rule.Category == "recovery" && r.Status == "warning" {
			recovery = true
		}
		if r.Rule.Category == "hardening" && r.Status == "not_assessed" {
			hardening = true
		}
	}
	if !recovery || !hardening {
		t.Fatal("assessment scope not applied")
	}
	for _, scope := range []string{"invalid", "compliance", "vulnerabilities"} {
		s.Scope = scope
		if _, err := submit(s); err == nil {
			t.Fatal("accepted unavailable assessment", scope)
		}
	}
	s.Scope = "security"
	s.Category = "vendor"
	if _, err := submit(s); err == nil {
		t.Fatal("accepted conflicting category and scope")
	}
	s.Category = ""
	s.Technology = ""
	s.Format = "snapshot"
	s.Data, err = os.ReadFile("../../testdata/coordination.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := submit(s); err == nil {
		t.Fatal("rewrote saved coverage")
	}
}

func TestLayoutPostureCannotClaimScannerCoverage(t *testing.T) {
	id := "sha256:" + strings.Repeat("1", 64)
	cfg := "sha256:" + strings.Repeat("2", 64)
	now := time.Now().UTC()
	body := `{"manifest":"` + id + `","config":"` + cfg + `","architecture":"arm64","variant":"v8","os":"linux","identity":"root"}`
	for _, doc := range []string{body, strings.Replace(body, id, cfg, 1), strings.Replace(body, "root", "pass", 1), strings.Replace(body, "arm64", "../", 1), strings.Replace(body, "}", `,"extra":"private"}`, 1)} {
		raw, _ := json.Marshal(submission{Format: "oci-layout", Asset: id, Application: "demo", Captured: now, Data: []byte(doc)})
		req, err := prepare(raw, now)
		if doc != body {
			if err == nil {
				t.Fatal("malformed layout")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		p, err := report.ReadPortfolio(bytes.NewReader(req.Source), false, "")
		if err != nil || p.Totals.Gaps != 4 || len(p.Coverage) != 4 || len(p.Findings) != 0 || !bytes.Contains(req.Source, []byte("linux/arm64/v8")) || !bytes.Contains(req.Source, []byte(`"default_root":"true"`)) {
			t.Fatal("unexpected projection", err, string(req.Source))
		}
		for _, r := range p.Coverage {
			if r.Status != "unavailable" {
				t.Fatal(r)
			}
		}
	}
}
