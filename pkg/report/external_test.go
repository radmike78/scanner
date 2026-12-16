package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

func reportSet(t *testing.T) (string, time.Time, map[string][]byte) {
	t.Helper()
	var d resultDocument
	if err := json.Unmarshal(sample(t, "results"), &d); err != nil {
		t.Fatal(err)
	}
	a := d.Assets[0]
	docs := map[string][]byte{}
	for _, r := range a.Runs {
		docs[r.Engine] = r.Report
	}
	docs["trivy"] = bytes.Replace(docs["trivy"], []byte(`"Severity": "HIGH"`), []byte(`"Severity":"HIGH","CweIDs":["CWE-295"],"CVSS":{"nvd":{"V3Vector":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"}}`), 1)
	docs["cyclonedx"] = fmt.Appendf(nil, `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","hashes":[{"alg":"SHA-256","content":"%s"}]}},"components":[{"bom-ref":"os/demo-lib","name":"demo-lib","version":"1.0","purl":"pkg:deb/debian/demo-lib@1.0"},{"bom-ref":"os/demo-data","name":"demo-data","version":"2.0","purl":"pkg:deb/debian/demo-data@2.0"}]}`, a.ID[7:])
	docs["spdx"] = fmt.Appendf(nil, `{"spdxVersion":"SPDX-2.3","documentDescribes":["SPDXRef-root"],"packages":[{"SPDXID":"SPDXRef-root","checksums":[{"algorithm":"SHA256","checksumValue":"%s"}]},{"SPDXID":"SPDXRef-lib","name":"demo-lib","versionInfo":"1.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/demo-lib@1.0"}]},{"SPDXID":"SPDXRef-data","name":"demo-data","versionInfo":"2.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/demo-data@2.0"}]}]}`, a.ID[7:])
	docs["openvex"] = fmt.Appendf(nil, `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:demo","author":"Demo","timestamp":"2026-12-10T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2099-90001"},"products":[{"@id":"%s"}],"status":"not_affected","impact_statement":"Unreviewed supplier claim"}]}`, a.ID)
	docs["xccdf"] = fmt.Appendf(nil, `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><target>%s</target><rule-result idref="demo-rule"><result>fail</result></rule-result></TestResult>`, a.ID)
	docs["oval"] = fmt.Appendf(nil, `<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5"><results><system><definitions><definition definition_id="oval:org:def:2" result="true"/></definitions><oval_system_characteristics xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5"><system_info><primary_host_name>%s</primary_host_name></system_info></oval_system_characteristics></system></results></oval_results>`, a.ID)
	return a.ID, d.Captured, docs
}
func TestExternalSet(t *testing.T) {
	id, at, docs := reportSet(t)
	var out, again bytes.Buffer
	for _, b := range []*bytes.Buffer{&out, &again} {
		gaps, err := ImportFiles(id, "Checkout", at, docs, b)
		if err != nil || gaps != 4 {
			t.Fatal(gaps, err)
		}
	}
	if !bytes.Equal(out.Bytes(), again.Bytes()) {
		t.Fatal("unstable import")
	}
	p := readSample(t, out.Bytes(), "")
	if len(p.Imports) != 1 || len(p.Imports[0].Packages) != 2 || len(p.Imports[0].Statements) != 1 || len(p.Checks) < 2 || len(p.Coverage) != 4 || len(p.Findings) != 2 {
		t.Fatal(p.Totals, len(p.Checks))
	}
	for k, b := range docs {
		if p.Imports[0].Sources[k] != fmt.Sprintf("%x", sha256.Sum256(b)) {
			t.Fatal(k)
		}
	}
	for _, r := range p.Coverage {
		if r.Status != "partial" {
			t.Fatal(r)
		}
	}
	for _, f := range p.Findings {
		if f.Advisory == "CVE-2099-90001" && (len(f.Engines) != 4 || !f.Conflict || f.Decision != nil || f.Intelligence.Conditions == nil || !strings.Contains(f.Intelligence.Mechanism, "CWE-295") || f.Intelligence.Incident || f.Intelligence.Reachable) {
			t.Fatal(f.Intelligence, f.Engines)
		}
	}
	for _, k := range []string{"spdx", "cyclonedx", "openvex", "xccdf", "oval"} {
		out.Reset()
		if gaps, err := ImportFiles(id, "Checkout", at, map[string][]byte{k: docs[k]}, &out); err != nil || gaps != 4 || len(readSample(t, out.Bytes(), "").Findings) != 0 {
			t.Fatal(k, gaps, err)
		}
	}
}
func TestExternalRejectsSubstitution(t *testing.T) {
	id, at, docs := reportSet(t)
	for key, data := range docs {
		bad := bytes.ReplaceAll(data, []byte(id[7:]), []byte(strings.Repeat("b", 64)))
		if bytes.Equal(data, bad) {
			t.Fatal(key)
		}
		set := maps.Clone(docs)
		set[key] = bad
		var out bytes.Buffer
		if _, err := ImportFiles(id, "Checkout", at, set, &out); err == nil || out.Len() != 0 {
			t.Fatal(key)
		}
	}
	for _, m := range [][3]string{{"spdx", "demo-lib@1.0", "demo-lib@1.1"}, {"cyclonedx", "demo-data@2.0", "other@2.0"}, {"openvex", "2026-12", "2099-12"}, {"openvex", "@id", "wrong"}, {"openvex", `"version":1`, `"version":1,"version":2`}, {"xccdf", "<TestResult", "<!DOCTYPE bad><TestResult"}, {"trivy", "1.0", "9.0"}} {
		set := maps.Clone(docs)
		set[m[0]] = bytes.Replace(set[m[0]], []byte(m[1]), []byte(m[2]), 1)
		var out bytes.Buffer
		if _, err := ImportFiles(id, "Checkout", at, set, &out); err == nil || out.Len() != 0 {
			t.Fatal(m)
		}
	}
}
