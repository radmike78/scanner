package control

import (
	"strings"
	"testing"
)

const x = `<TestResult xmlns="` + xccdf + `"><target>host</target><rule-result idref="rule"><result>pass</result></rule-result></TestResult>`
const o = `<oval_results xmlns="` + oval + `"><results><system><definitions><definition definition_id="oval:org:def:2" result="true"/></definitions><oval_system_characteristics xmlns="` + system + `"><system_info><primary_host_name>host</primary_host_name></system_info></oval_system_characteristics></system></results></oval_results>`
const c = `<CHECKLIST><ASSET><HOST_NAME>host</HOST_NAME></ASSET><STIGS><iSTIG><VULN><STIG_DATA><VULN_ATTRIBUTE>Vuln_Num</VULN_ATTRIBUTE><ATTRIBUTE_DATA>V-123</ATTRIBUTE_DATA></STIG_DATA><STATUS>Open</STATUS></VULN></iSTIG></STIGS></CHECKLIST>`

func TestEvidence(t *testing.T) {
	for _, tt := range []struct{ format, raw, method, result string }{
		{"xccdf", x, "automated", "pass"},
		{"xccdf", `<Benchmark xmlns="` + xccdf + `">` + strings.Replace(x, "pass", "fixed", 1) + `</Benchmark>`, "automated", "inconclusive"},
		{"oval", o, "oval", "true"},
		{"ckl", c, "manual", "fail"},
		{"ckl", strings.Replace(c, "Open", "Not_Reviewed", 1), "manual", "inconclusive"},
	} {
		claims, err := Parse([]byte(tt.raw), tt.format, "host")
		if err != nil || len(claims) != 1 || claims[0].Method != tt.method || claims[0].Result != tt.result {
			t.Error(tt.format, claims, err)
		}
		if _, err = Parse([]byte(tt.raw), tt.format, "other"); err == nil {
			t.Error("foreign target", tt.format)
		}
	}
}
func TestXMLBoundaries(t *testing.T) {
	for _, raw := range []string{
		x + x, "<!DOCTYPE x>" + x, "<?custom?>" + x,
		strings.Replace(x, "pass", "&undefined;", 1),
		strings.Replace(x, "pass", "<a>pass</a>", 1),
		strings.Replace(x, "pass", "pass</result><result>fail", 1),
		strings.Replace(x, "<result>", "<override/><result>", 1),
		strings.Replace(x, "idref=", `idref="x" idref=`, 1),
		strings.Replace(x, "idref=", `xmlns:v="urn:other" v:idref=`, 1),
		strings.Replace(x, "<target>", "<target>other</target><target>", 1),
		strings.Replace(x, "pass", strings.Repeat("<a>", 49)+strings.Repeat("</a>", 49), 1),
		strings.Replace(x, "pass", "not-a-result", 1),
		strings.Replace(x, xccdf, "other", 1),
		strings.Replace(x, "</TestResult>", strings.Repeat(`<rule-result idref="rule"><result>fail</result></rule-result>`, 256)+"</TestResult>", 1),
	} {
		if _, err := Parse([]byte(raw), "xccdf", "host"); err == nil {
			t.Error("accepted ambiguous evidence", len(raw))
		}
	}
	if _, err := Parse([]byte(strings.Replace(o, "true", "pass", 1)), "oval", "host"); err == nil {
		t.Error("accepted non-OVAL status")
	}
	if _, err := Parse([]byte(strings.Replace(c, "Open", "Closed", 1)), "ckl", "host"); err == nil {
		t.Error("accepted unknown status")
	}
}
func FuzzXML(f *testing.F) {
	for _, raw := range []string{"", "<a/>", x, o, c} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, format := range []string{"xccdf", "oval", "ckl"} {
			claims, err := Parse([]byte(raw), format, "host")
			if err == nil && (len(claims) == 0 || len(claims) > 256) {
				t.Fatal(len(claims))
			}
		}
	})
}
func BenchmarkXCCDF(b *testing.B) {
	for b.Loop() {
		if _, err := Parse([]byte(x), "xccdf", "host"); err != nil {
			b.Fatal(err)
		}
	}
}
