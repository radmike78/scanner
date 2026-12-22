package explain

import "github.com/radmike78/scanner/pkg/brief"

// A CVE number tells a reader nothing. What they can recognise is the kind
// of flaw: something that lets an attacker run commands, something that
// leaks data, something that only crashes the service. The report lists
// vulnerabilities under these flawKinds, and the number is a detail of each.

// Kind is a family of flaws a reader can recognise by what goes wrong.
type Kind string

const (
	KindRunCode   Kind = "run_code"
	KindMemory    Kind = "memory"
	KindInjection Kind = "injection"
	KindAccess    Kind = "access"
	KindPrivilege Kind = "privilege"
	KindReach     Kind = "reach"
	KindLeak      Kind = "leak"
	KindCrypto    Kind = "crypto"
	KindUsers     Kind = "users"
	KindCrash     Kind = "crash"
	KindOther     Kind = "other"
)

// kindInfo is a kind's name and a line saying what it means.
type kindInfo struct {
	Kind    Kind
	Label   string
	Meaning string
}

// flawKinds are in the order a reader should see them: what gives an attacker
// the most comes first.
var flawKinds = []kindInfo{
	{KindRunCode, "Runs an attacker's code or commands", "The attacker gets the program to run something of their choosing."},
	{KindPrivilege, "Gains more privileges", "Someone with a little access ends up with a lot."},
	{KindMemory, "Memory errors", "The program reads or writes memory it should not, which can crash it, leak data or let an attacker take it over."},
	{KindInjection, "Injection", "Instructions are smuggled in as data, into a database query, a document or a request."},
	{KindAccess, "Gets past a login or permission check", "The attacker gets in, or does something their account should not allow."},
	{KindReach, "Reaches files or systems it should not", "The program is made to read or write files, or call other systems, on the attacker's behalf."},
	{KindLeak, "Leaks information", "Data the attacker should not see is shown to them."},
	{KindCrypto, "Weak encryption or certificate checks", "Encrypted data can be read or forged, or a server can be impersonated."},
	{KindUsers, "Attacks the application's users", "The flaw is used against the people using the application, in their browsers."},
	{KindCrash, "Crashes or stalls the service", "The attacker can take the service down. They do not get in."},
	{KindOther, "Kind of flaw not stated", "The public record does not say what kind of flaw it is."},
}

var kindOfClass = map[brief.Class]Kind{
	brief.ClassCodeExecution: KindRunCode, brief.ClassCommandInjection: KindRunCode, brief.ClassBackdoor: KindRunCode,
	brief.ClassPrivilege:        KindPrivilege,
	brief.ClassMemoryCorruption: KindMemory, brief.ClassMemoryRead: KindMemory,
	brief.ClassInjection: KindInjection, brief.ClassSQLInjection: KindInjection, brief.ClassXXE: KindInjection,
	brief.ClassPrototype: KindInjection, brief.ClassSmuggling: KindInjection,
	brief.ClassAuthBypass: KindAccess, brief.ClassAuthorization: KindAccess, brief.ClassCredentials: KindAccess, brief.ClassRace: KindAccess,
	brief.ClassPathTraversal: KindReach, brief.ClassSSRF: KindReach,
	brief.ClassInfoDisclosure: KindLeak,
	brief.ClassCrypto:         KindCrypto, brief.ClassCertificate: KindCrypto,
	brief.ClassClientSide: KindUsers, brief.ClassRedirect: KindUsers,
	brief.ClassDenialOfService: KindCrash,
}

// kindOf says which kind a weakness class belongs to.
func kindOf(c brief.Class) kindInfo {
	k, ok := kindOfClass[c]
	if !ok {
		k = KindOther
	}
	for _, info := range flawKinds {
		if info.Kind == k {
			return info
		}
	}
	return flawKinds[len(flawKinds)-1]
}

// softwareKind says what sort of thing a package is, from how it is
// packaged.
func softwareKind(packageType string) string {
	switch packageType {
	case "python":
		return "Python library"
	case "java":
		return "Java library"
	case "npm":
		return "JavaScript library"
	case "golang":
		return "Go library"
	case "deb", "rpm", "apk":
		return "operating system package"
	}
	return ""
}
