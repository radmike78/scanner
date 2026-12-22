package explain

import (
	"strings"
	"testing"

	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/finding"
)

// A reader recognises what goes wrong, not a CVE number: every
// vulnerability is filed under a kind of flaw with a plain name.
func TestEveryVulnerabilityIsFiledUnderAKindOfFlaw(t *testing.T) {
	with := func(cwe string) func(*finding.Finding) {
		return func(f *finding.Finding) { f.Weaknesses = []string{cwe} }
	}
	r := build(t,
		vuln("CVE-2026-0001", "openssl", "3.0.7-1", "3.0.7-9", with("CWE-78")),
		vuln("CVE-2026-0002", "zlib", "1.2.11-1", "1.2.11-4", with("CWE-787")),
		vuln("CVE-2026-0003", "curl", "7.76-1", "7.76-9", with("CWE-918")),
		vuln("CVE-2026-0004", "bash", "5.1-1", "5.1-9", with("CWE-400")),
		vuln("CVE-2026-0005", "glibc", "2.34-1", "2.34-9", nil),
	)
	want := map[string]string{
		"CVE-2026-0001": "Runs an attacker's code or commands",
		"CVE-2026-0002": "Memory errors",
		"CVE-2026-0003": "Reaches files or systems it should not",
		"CVE-2026-0004": "Crashes or stalls the service",
		"CVE-2026-0005": "Kind of flaw not stated",
	}
	for _, v := range r.Vulns {
		if v.KindLabel != want[v.ID] || v.Kind == "" {
			t.Errorf("%s is filed under %q (%s), want %q", v.ID, v.KindLabel, v.Kind, want[v.ID])
		}
	}
	// Every class Krino knows has a kind, and every kind has a name and
	// a line saying what it means.
	for _, c := range []brief.Class{brief.ClassCodeExecution, brief.ClassCommandInjection, brief.ClassMemoryCorruption, brief.ClassMemoryRead,
		brief.ClassDenialOfService, brief.ClassInjection, brief.ClassSQLInjection, brief.ClassPathTraversal, brief.ClassAuthBypass,
		brief.ClassAuthorization, brief.ClassPrivilege, brief.ClassInfoDisclosure, brief.ClassCrypto, brief.ClassCertificate, brief.ClassSSRF,
		brief.ClassClientSide, brief.ClassSmuggling, brief.ClassXXE, brief.ClassBackdoor, brief.ClassPrototype, brief.ClassRedirect,
		brief.ClassCredentials, brief.ClassRace} {
		if k := kindOf(c); k.Kind == KindOther {
			t.Errorf("%s has no kind of flaw", c)
		}
	}
	seen := map[Kind]bool{}
	for _, k := range flawKinds {
		if k.Label == "" || k.Meaning == "" || seen[k.Kind] {
			t.Errorf("kind %+v", k)
		}
		seen[k.Kind] = true
	}
	if kindOf(brief.ClassUnknown).Kind != KindOther || softwareKind("python") != "Python library" || softwareKind("rpm") != "operating system package" {
		t.Error("the fallbacks are wrong")
	}

	var page strings.Builder
	if err := WriteHTML(&page, r, 0); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{`data-k="run_code"`, `data-k="memory"`, `<span class="kind">Crashes or stalls the service</span>`, `"Label":"Memory errors"`} {
		if !strings.Contains(page.String(), must) {
			t.Errorf("the page is missing %s", must)
		}
	}
}
