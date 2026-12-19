package report

import "github.com/radmike78/scanner/pkg/brief"

// Translate one unambiguous weakness family to containment and a regression
// check. Do not let a higher-ranked class override contradictory evidence.
func protection(f *Instance, rec Record) (string, string) {
	class := brief.ClassUnknown
	add := func(cwe string) bool {
		c, _ := brief.Classify([]string{cwe})
		if c == brief.ClassUnknown {
			return true
		}
		if class != brief.ClassUnknown && class != c {
			return false
		}
		class = c
		return true
	}
	for _, cwe := range rec.CWEs {
		if !add(cwe) {
			return "", ""
		}
	}
	for _, e := range f.Evidence {
		if c := e.Context; c != nil && c.Advisory != nil && !add(c.Advisory.CWE) {
			return "", ""
		}
	}
	switch class {
	case brief.ClassAuthBypass, brief.ClassAuthorization:
		return "Keep access checks inside every protected operation, including background requests. Restrict sensitive operations to the roles that need them.", "Compare allowed and denied transactions across users and tenants. A denied operation must leave the record unchanged."
	case brief.ClassSQLInjection:
		return "Limit the application database account to the tables and operations it needs. Separate reporting access from write privileges.", "Check parameterized queries against disposable records. Verify search results and ensure one tenant cannot read or change another tenant’s data."
	case brief.ClassCredentials, brief.ClassInfoDisclosure, brief.ClassMemoryRead:
		return "Limit sensitive inputs and keep credentials out of logs and exports. Isolate the affected operation while testing the repair.", "Check output, errors and logs with disposable records. Confirm that only authorized accounts see the expected fields."
	case brief.ClassDenialOfService:
		return "Limit request volume and bound work per request. Reserve capacity for essential transactions.", "Measure availability, queue length, response times and resource use against the approved baseline under equal workloads."
	case brief.ClassCertificate:
		return "Keep certificate and server name checks enabled. Limit outbound traffic to the destinations the application needs.", "Test trusted, expired and incorrectly named certificates on a disposable service. Only the trusted identity should connect."
	case brief.ClassSSRF, brief.ClassXXE, brief.ClassRedirect:
		return "Restrict destinations to the approved service list and block unnecessary outbound requests.", "Test required integrations and denied destinations with isolated test services. Verify the effective network policy."
	case brief.ClassPathTraversal:
		return "Limit the process to the folders it needs. Mount reference data read-only and keep secrets out of writable locations.", "Confirm authorized file operations still work and the process cannot access unrelated test directories."
	case brief.ClassCommandInjection, brief.ClassCodeExecution, brief.ClassPrivilege:
		return "Restrict access to the affected feature, remove unnecessary process permissions and isolate credentials.", "Exercise the repaired operation with the vendor regression suite. Check effective privileges, process isolation and access to mounted data."
	case brief.ClassClientSide, brief.ClassInjection, brief.ClassPrototype:
		return "Restrict the affected input path and enforce the expected data format before accepting a change.", "Verify that ordinary input is preserved and rejected input has no effect on other users or saved records."
	}
	return "", ""
}
