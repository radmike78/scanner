package brief

// Consequences are educational possibilities. A term alone never establishes
// local applicability, incident status or permissions.
type Consequence struct {
	Term       string `json:"term"`
	Meaning    string `json:"meaning"`
	Damage     string `json:"damage"`
	Protection string `json:"protection"`
}

func Glossary() []Consequence {
	return []Consequence{
		{"Remote code execution", "Someone could make the application run instructions they supply from another system.", "They could read files or change records within the program’s permissions. Access to the host would require separate evidence.", "Limit who can reach the affected feature and remove unnecessary file, database and account permissions to contain possible damage."},
		{"Privilege escalation", "Someone with limited access could gain additional permissions.", "They could change settings or records reserved for a more powerful account. The affected permission boundary determines how far access extends.", "Restrict access to privileged functions and test that ordinary accounts cannot perform administrative changes."},
		{"Authentication bypass", "Someone could get past the check that proves who they are.", "Protected pages or operations could become available without a valid sign-in. Further permission checks may still limit access.", "Restrict the affected entry point and require an independent identity check before requests reach it."},
		{"Authorization bypass", "A user could act beyond the permissions of their account.", "They might see another user’s orders or change records they do not own if those actions rely on the broken check.", "Enforce ownership at the operation itself and test denied requests across accounts."},
		{"Information disclosure", "Someone could read information intended to be private.", "Exposed records or process memory could reveal sensitive values. The information actually present determines the damage.", "Limit access to sensitive records and reduce what the affected service retains or returns."},
		{"Denial of service", "Legitimate requests could slow down or stop completing.", "A busy or unavailable service could delay transactions and cause timeouts in applications that rely on it.", "Limit request rates and resource use. Test that ordinary requests and dependent services still work under load."},
		{"Arbitrary file access", "Someone could read files outside the permitted location.", "Readable configuration or stored documents could expose private details.", "Limit mounted directories and read permissions so unrelated files are outside the process’s reach."},
		{"Arbitrary file modification", "Someone could change files the application should leave alone.", "Writable settings or documents could be altered, causing errors or loss of trusted information.", "Make unrelated paths read-only and verify file contents against a trusted copy."},
		{"Container escape", "A flaw could let an operation cross the boundary that separates a container from its host.", "Host files or resources outside the container might become reachable. The runtime and isolation settings determine what is possible.", "Restrict untrusted images, host mounts and elevated permissions. Check the container runtime against its vendor advisory."},
		{"Credential exposure", "Passwords, keys or access tokens could become visible to another party.", "Someone might use a still-valid secret to access the resources it permits.", "Reduce secret access and token lifetime. Review usage and replace any credentials confirmed exposed."},
		{"Data corruption", "Stored or processed information could be changed or damaged.", "Incorrect balances, invalid output or unusable records could interrupt normal operations.", "Restrict writes, check record consistency and test recovery from a known good copy."},
		{"Supply-chain compromise", "Software obtained from a trusted channel could contain an unauthorized change.", "Applications that use the affected build could inherit unsafe behavior or altered results.", "Isolate suspect builds and compare their origin and contents with independently verified replacements before reuse."},
	}
}

// Public historical scenarios, keyed to primary records at cve.org. These
// explain scope, never local version ranges or current vendor fix status.
type Scenario struct{ Term, Condition string }

func Historical(id string) Scenario {
	return historical[id]
}

var historical = map[string]Scenario{
	"CVE-2014-0160":  {"Information disclosure", "Affected OpenSSL builds could reveal process memory when the heartbeat feature was enabled."},
	"CVE-2021-4034":  {"Privilege escalation", "A local user could gain extra rights through the affected polkit administrative helper, pkexec."},
	"CVE-2021-44228": {"Remote code execution", "Affected Log4j Core builds could treat outside text as instructions when recording it in an application log. Having only the Log4j API package does not establish exposure."},
	"CVE-2022-22965": {"Remote code execution", "Certain Spring applications could let incoming request data change how the server behaves. Confirm the Java version, server and packaging."},
	"CVE-2023-22515": {"Authorization bypass", "Affected self-managed Confluence installations could allow unauthorized creation of administrator accounts. Restrict access to setup functions while testing the repair."},
	"CVE-2023-44487": {"Denial of service", "Affected web servers could spend resources on cancelled requests when serving traffic over HTTP/2."},
	"CVE-2024-21626": {"Container escape", "Affected runc versions could expose host files during container startup or command execution. Check the host runtime separately from the image."},
	"CVE-2024-27198": {"Authentication bypass", "An affected on-premises TeamCity server could allow access to protected functions without a valid sign-in."},
	"CVE-2024-3094":  {"Supply-chain compromise", "Certain XZ release archives contained unauthorized changes. Verify where the installed library came from and how it was built."},
	"CVE-2024-3400":  {"Remote code execution", "Affected PAN-OS firewalls with specific GlobalProtect configurations could run unauthorized commands. Check the enabled gateway or portal."},
	"CVE-2024-39689": {"", "Affected certifi releases still trust certificates from GLOBALTRUST. A client using that list could accept a false identity and send private data to the wrong server."},
	"CVE-2024-6387":  {"Remote code execution", "A timing flaw in certain OpenSSH server builds could allow outside instructions to run. Check the operating system, server build and vendor fixes."},
	"CVE-2025-29927": {"Authorization bypass", "Affected Next.js applications could skip access checks performed only by request middleware. A second permission check inside each protected operation limits what an unauthorized request can do."},
}
