package brief

import "strings"

// Class is a family of weaknesses that give an attacker the same thing.
type Class string

const (
	ClassCodeExecution    Class = "code_execution"
	ClassCommandInjection Class = "command_injection"
	ClassMemoryCorruption Class = "memory_corruption"
	ClassMemoryRead       Class = "memory_read"
	ClassDenialOfService  Class = "denial_of_service"
	ClassInjection        Class = "injection"
	ClassSQLInjection     Class = "sql_injection"
	ClassPathTraversal    Class = "path_traversal"
	ClassAuthBypass       Class = "authentication_bypass"
	ClassAuthorization    Class = "authorization_bypass"
	ClassPrivilege        Class = "privilege_escalation"
	ClassInfoDisclosure   Class = "information_disclosure"
	ClassCrypto           Class = "cryptographic_weakness"
	ClassCertificate      Class = "certificate_validation"
	ClassSSRF             Class = "server_side_request_forgery"
	ClassClientSide       Class = "client_side_injection"
	ClassSmuggling        Class = "request_smuggling"
	ClassXXE              Class = "xml_external_entity"
	ClassBackdoor         Class = "backdoor"
	ClassPrototype        Class = "prototype_pollution"
	ClassRedirect         Class = "open_redirect"
	ClassCredentials      Class = "credential_exposure" // #nosec G101 -- Finding class label only, no authentication value.
	ClassRace             Class = "race_condition"
	ClassUnknown          Class = "unknown"
)

// classInfo is what a weakness class gives an attacker, in words a person
// who is not a security specialist can act on.
type classInfo struct {
	Name  string
	Gives string
	// Total is true when the class hands over control of the program by its
	// nature, which is SSVC's "total" technical impact.
	Total bool
}

var classes = map[Class]classInfo{
	ClassCodeExecution:    {"code execution", "run their own code", true},
	ClassCommandInjection: {"command injection", "run commands with the program's privileges", true},
	ClassMemoryCorruption: {"memory corruption", "corrupt the program's memory, which can crash it and often lets an attacker run their own code", false},
	ClassMemoryRead:       {"out-of-bounds read", "read memory they should not see, which can include keys, passwords and session data", false},
	ClassDenialOfService:  {"denial of service", "crash or stall the program, taking the service down", false},
	ClassInjection:        {"injection", "smuggle instructions into data the program trusts", false},
	ClassSQLInjection:     {"SQL injection", "read or change the program's database", false},
	ClassPathTraversal:    {"path traversal", "read or write files outside the places the program meant to allow", false},
	ClassAuthBypass:       {"authentication bypass", "get in without valid credentials", false},
	ClassAuthorization:    {"authorization bypass", "do things their account should not be allowed to do", false},
	ClassPrivilege:        {"privilege escalation", "gain more privileges than they started with", true},
	ClassInfoDisclosure:   {"information disclosure", "read information they should not see", false},
	ClassCrypto:           {"cryptographic weakness", "weaken encryption, so data can be read or forged", false},
	ClassCertificate:      {"certificate validation failure", "impersonate a server or read and change traffic in transit", false},
	ClassSSRF:             {"server-side request forgery", "make the server send requests to internal systems on their behalf", false},
	ClassClientSide:       {"cross-site scripting", "run script in the browsers of the application's users", false},
	ClassSmuggling:        {"request smuggling", "slip requests past front-end security controls", false},
	ClassXXE:              {"XML external entity", "read files from the server and reach internal systems through crafted XML", false},
	ClassBackdoor:         {"backdoor", "use a hidden way in that was planted in the software", true},
	ClassPrototype:        {"prototype pollution", "change how the program behaves, sometimes enough to run code", false},
	ClassRedirect:         {"open redirect", "send the application's users to a site of their choosing", false},
	ClassCredentials:      {"credential exposure", "obtain credentials the program uses, and log in as it", false},
	ClassRace:             {"race condition", "win a timing race to bypass a check", false},
}

// cweClass maps CWE identifiers to classes. It covers the weaknesses that
// account for nearly all CVEs in container images; anything else falls back
// to what the CVSS impact metrics say.
var cweClass = map[string]Class{
	"CWE-94": ClassCodeExecution, "CWE-95": ClassCodeExecution, "CWE-502": ClassCodeExecution,
	"CWE-434": ClassCodeExecution, "CWE-426": ClassCodeExecution, "CWE-427": ClassCodeExecution,
	"CWE-134": ClassCodeExecution, "CWE-1336": ClassCodeExecution,
	"CWE-77": ClassCommandInjection, "CWE-78": ClassCommandInjection, "CWE-88": ClassCommandInjection,
	"CWE-787": ClassMemoryCorruption, "CWE-119": ClassMemoryCorruption, "CWE-120": ClassMemoryCorruption,
	"CWE-121": ClassMemoryCorruption, "CWE-122": ClassMemoryCorruption, "CWE-416": ClassMemoryCorruption,
	"CWE-415": ClassMemoryCorruption, "CWE-190": ClassMemoryCorruption, "CWE-191": ClassMemoryCorruption,
	"CWE-129": ClassMemoryCorruption, "CWE-131": ClassMemoryCorruption, "CWE-704": ClassMemoryCorruption,
	"CWE-843": ClassMemoryCorruption, "CWE-822": ClassMemoryCorruption, "CWE-824": ClassMemoryCorruption,
	"CWE-680": ClassMemoryCorruption, "CWE-763": ClassMemoryCorruption, "CWE-681": ClassMemoryCorruption,
	"CWE-125": ClassMemoryRead, "CWE-126": ClassMemoryRead, "CWE-127": ClassMemoryRead,
	"CWE-908": ClassMemoryRead, "CWE-457": ClassMemoryRead,
	"CWE-400": ClassDenialOfService, "CWE-770": ClassDenialOfService, "CWE-674": ClassDenialOfService,
	"CWE-835": ClassDenialOfService, "CWE-834": ClassDenialOfService, "CWE-1333": ClassDenialOfService,
	"CWE-476": ClassDenialOfService, "CWE-401": ClassDenialOfService, "CWE-404": ClassDenialOfService,
	"CWE-617": ClassDenialOfService, "CWE-369": ClassDenialOfService, "CWE-772": ClassDenialOfService,
	"CWE-754": ClassDenialOfService, "CWE-703": ClassDenialOfService, "CWE-755": ClassDenialOfService,
	"CWE-407": ClassDenialOfService, "CWE-409": ClassDenialOfService, "CWE-789": ClassDenialOfService,
	"CWE-74": ClassInjection, "CWE-113": ClassInjection, "CWE-117": ClassInjection, "CWE-116": ClassInjection,
	"CWE-93": ClassInjection, "CWE-91": ClassInjection, "CWE-643": ClassInjection, "CWE-917": ClassInjection,
	"CWE-89": ClassSQLInjection,
	"CWE-22": ClassPathTraversal, "CWE-23": ClassPathTraversal, "CWE-36": ClassPathTraversal,
	"CWE-59": ClassPathTraversal, "CWE-73": ClassPathTraversal, "CWE-61": ClassPathTraversal,
	"CWE-287": ClassAuthBypass, "CWE-306": ClassAuthBypass, "CWE-290": ClassAuthBypass,
	"CWE-288": ClassAuthBypass, "CWE-294": ClassAuthBypass, "CWE-305": ClassAuthBypass,
	"CWE-307": ClassAuthBypass, "CWE-384": ClassAuthBypass, "CWE-613": ClassAuthBypass,
	"CWE-640": ClassAuthBypass, "CWE-1390": ClassAuthBypass,
	"CWE-285": ClassAuthorization, "CWE-862": ClassAuthorization, "CWE-863": ClassAuthorization,
	"CWE-639": ClassAuthorization, "CWE-284": ClassAuthorization, "CWE-1220": ClassAuthorization,
	"CWE-352": ClassAuthorization, "CWE-693": ClassAuthorization, "CWE-1188": ClassAuthorization,
	"CWE-269": ClassPrivilege, "CWE-250": ClassPrivilege, "CWE-732": ClassPrivilege,
	"CWE-276": ClassPrivilege, "CWE-266": ClassPrivilege, "CWE-268": ClassPrivilege, "CWE-274": ClassPrivilege,
	"CWE-200": ClassInfoDisclosure, "CWE-209": ClassInfoDisclosure, "CWE-532": ClassInfoDisclosure,
	"CWE-203": ClassInfoDisclosure, "CWE-204": ClassInfoDisclosure, "CWE-208": ClassInfoDisclosure,
	"CWE-212": ClassInfoDisclosure, "CWE-215": ClassInfoDisclosure, "CWE-226": ClassInfoDisclosure,
	"CWE-311": ClassInfoDisclosure, "CWE-312": ClassInfoDisclosure, "CWE-319": ClassInfoDisclosure,
	"CWE-359": ClassInfoDisclosure, "CWE-497": ClassInfoDisclosure, "CWE-538": ClassInfoDisclosure,
	"CWE-326": ClassCrypto, "CWE-327": ClassCrypto, "CWE-328": ClassCrypto, "CWE-330": ClassCrypto,
	"CWE-331": ClassCrypto, "CWE-338": ClassCrypto, "CWE-347": ClassCrypto, "CWE-345": ClassCrypto,
	"CWE-354": ClassCrypto, "CWE-325": ClassCrypto, "CWE-323": ClassCrypto, "CWE-916": ClassCrypto,
	"CWE-385": ClassCrypto, "CWE-1240": ClassCrypto,
	"CWE-295": ClassCertificate, "CWE-297": ClassCertificate, "CWE-296": ClassCertificate, "CWE-299": ClassCertificate,
	"CWE-918": ClassSSRF,
	"CWE-79":  ClassClientSide, "CWE-80": ClassClientSide, "CWE-87": ClassClientSide, "CWE-1021": ClassClientSide,
	"CWE-444": ClassSmuggling,
	"CWE-611": ClassXXE, "CWE-776": ClassXXE, "CWE-827": ClassXXE,
	"CWE-506": ClassBackdoor, "CWE-912": ClassBackdoor, "CWE-507": ClassBackdoor, "CWE-510": ClassBackdoor,
	"CWE-1321": ClassPrototype, "CWE-915": ClassPrototype,
	"CWE-601": ClassRedirect,
	"CWE-798": ClassCredentials, "CWE-522": ClassCredentials, "CWE-256": ClassCredentials,
	"CWE-259": ClassCredentials, "CWE-321": ClassCredentials, "CWE-521": ClassCredentials,
	"CWE-362": ClassRace, "CWE-367": ClassRace, "CWE-364": ClassRace, "CWE-366": ClassRace,
}

// classRank orders classes by how much they give an attacker, so a CVE
// tagged with several CWEs is described by the worst of them.
var classRank = map[Class]int{
	ClassBackdoor: 20, ClassCodeExecution: 19, ClassCommandInjection: 18, ClassPrivilege: 17,
	ClassMemoryCorruption: 16, ClassSQLInjection: 15, ClassXXE: 14, ClassAuthBypass: 13,
	ClassSSRF: 12, ClassPathTraversal: 11, ClassCredentials: 10, ClassAuthorization: 9,
	ClassSmuggling: 8, ClassCertificate: 7, ClassPrototype: 7, ClassInjection: 6,
	ClassMemoryRead: 6, ClassCrypto: 5, ClassInfoDisclosure: 5, ClassClientSide: 4,
	ClassRace: 3, ClassDenialOfService: 2, ClassRedirect: 1, ClassUnknown: 0,
}

// Classify returns the most serious class among the CWEs, and the CWE that
// produced it.
func Classify(cwes []string) (Class, string) {
	best, from := ClassUnknown, ""
	for _, c := range cwes {
		c = strings.ToUpper(strings.TrimSpace(c))
		if cl, ok := cweClass[c]; ok && classRank[cl] > classRank[best] {
			best, from = cl, c
		}
	}
	return best, from
}
