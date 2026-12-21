package explain

import (
	"strings"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/brief"
	"github.com/radmike78/scanner/pkg/finding"
)

// This file is the part of the report written for somebody who is not a
// security specialist. A CVE record says what is wrong in the vocabulary of
// people who find flaws for a living. A person deciding whether to spend a
// weekend on it needs something else: what the weakness is in everyday
// terms, what an attacker would actually do with it, step by step, and what
// that could cost the organisation.
//
// Everything here is general knowledge about a kind of flaw, combined with
// the facts of this finding: what an attack needs (from its CVSS vector),
// whether attack code exists, and where the software runs. It is written
// once per kind of flaw, by hand, and never claims more than the evidence:
// "could", not "will".

// Step is one stage of an attack, in order.
type Step struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// classStory is what Krino knows about one kind of flaw.
type classStory struct {
	// Short finishes the sentence "An attacker could ...".
	Short string
	// Everyday explains the weakness with something familiar.
	Everyday string
	// Trigger is what the attacker does to set the flaw off.
	Trigger string
	// Control is true when the flaw can hand the attacker the program.
	Control bool
	// After is what attackers typically do once it has worked.
	After string
	// Cost is the damage in an organisation's terms.
	Cost []string
	// Example is a well-known case of the same kind of flaw.
	Example string
}

var (
	afterControl = "Their own instructions now run with whatever rights the program has. From there the usual moves are to plant a hidden way back in, copy any passwords and keys the program can read, and use this system as a base to reach others."
	costControl  = []string{
		"Stolen data: anything this application can read could be copied, including customer records and passwords.",
		"Ransomware and downtime: systems can be locked for payment, or have to be rebuilt from scratch to be trusted again.",
		"A wider breach: one compromised system is the usual starting point for reaching the rest of the network.",
		"Disclosure: if personal or regulated data is involved, you may have to notify customers and regulators.",
	}
	costLeak = []string{
		"Exposed secrets: passwords, access keys and session data can be read, then used to log in as a legitimate user.",
		"Exposed customer or business data, which may have to be reported to regulators and the people affected.",
		"A follow-on attack: what leaks here is often the key to something more valuable elsewhere.",
	}
	costOutage = []string{
		"Downtime: the service stops answering, and so does everything that depends on it.",
		"Lost business and missed commitments while it is down, plus the staff time to bring it back.",
		"Sometimes a distraction: an outage can be used to pull attention away from another attack.",
	}
)

var stories = map[brief.Class]classStory{
	brief.ClassMemoryCorruption: {
		Short:    "take over the program, or crash it",
		Everyday: "Software sets aside a fixed amount of working space for each piece of data it handles. This flaw lets data spill outside that space and overwrite whatever sits next to it. It is like filling in a paper form and writing past the end of one box into the boxes below: the form now says things nobody intended.",
		Trigger:  "They send data that is deliberately too long or oddly shaped. It spills over and overwrites part of the program's memory. A careless overwrite just crashes the program. A carefully planned one replaces the program's own instructions with the attacker's.",
		Control:  true, After: afterControl, Cost: costControl,
		Example: "The WannaCry outbreak of 2017 used a memory flaw of this kind in Windows file sharing. It spread on its own across about 150 countries in days and disrupted hospitals in the UK's health service.",
	},
	brief.ClassCodeExecution: {
		Short:    "run their own commands on the system",
		Everyday: "The software can be tricked into treating something an outsider supplied as instructions to carry out. It is like a clerk who is handed a note by a stranger and simply does whatever it says.",
		Trigger:  "They send input that the software mistakes for instructions, and the software carries them out.",
		Control:  true, After: afterControl, Cost: costControl,
		Example: "The Equifax breach of 2017 began with a flaw of this kind in a web framework that had a fix available but had not been applied. Data on about 147 million people was taken.",
	},
	brief.ClassCommandInjection: {
		Short:    "run their own commands on the system",
		Everyday: "The software builds a command for the operating system out of text somebody else supplied, without checking it. It is like filling a blank in a signed order with whatever a stranger wrote, including \"and also hand over the keys\".",
		Trigger:  "They put extra commands inside an ordinary-looking input, such as a file name or a form field. The software passes the whole thing to the operating system, which runs the attacker's commands along with the intended one.",
		Control:  true, After: afterControl, Cost: costControl,
	},
	brief.ClassInjection: {
		Short:    "slip their own instructions into data the program trusts",
		Everyday: "The software mixes data from outside into something it then treats as trusted, without separating the two. It is like a form where what you write in the \"name\" box can change the meaning of the whole document.",
		Trigger:  "They craft input that looks like data but is read as instructions once the software combines it with its own.",
		After:    "What they gain depends on where the instructions land: changed records, bypassed checks, or in the worst case their own code running in the program.",
		Cost: []string{
			"Changed or corrupted data that the business then relies on.",
			"Security checks that quietly stop working, opening the way to further attacks.",
			"In the worst case, the same damage as a full takeover of the application.",
		},
		Example: "Log4Shell in December 2021 was a flaw of this family in a logging library used almost everywhere. Attackers were exploiting it across the internet within days of it becoming public.",
	},
	brief.ClassSQLInjection: {
		Short:    "read or change the application's database",
		Everyday: "The application builds its database questions out of text a visitor typed. An attacker can type something that changes the question itself. It is like asking a records clerk for \"the file for Smith, and also every other file in the building\" and having the clerk comply.",
		Trigger:  "They type a fragment of database language into an ordinary field such as a search box or a login form. The application passes it to the database, which answers the attacker's question instead of the intended one.",
		After:    "They read tables they should never see, such as user accounts and payment records, and sometimes change or delete them.",
		Cost: []string{
			"Stolen records: the whole database behind the application can be copied.",
			"Altered or destroyed data, such as changed balances or deleted orders.",
			"Disclosure duties and loss of customer trust when personal data is involved.",
		},
		Example: "The MOVEit attacks of 2023 used a database injection flaw in a file-transfer product to take data from thousands of organisations.",
	},
	brief.ClassMemoryRead: {
		Short:    "read secrets out of the program's memory",
		Everyday: "The software can be made to hand back more of its working memory than it should. It is like asking a clerk for one page and being handed the whole folder, including pages meant for other people.",
		Trigger:  "They send a request that claims to need more data than it really does. The software replies with whatever happens to be next to it in memory.",
		After:    "They repeat the request many times and sift what comes back for passwords, encryption keys and other people's data, then use those to log in as someone else or read protected traffic.",
		Cost:     costLeak,
		Example:  "Heartbleed in 2014 was exactly this, in the library that encrypts web traffic. Servers leaked passwords and private keys, and a large share of the internet had to replace its certificates.",
	},
	brief.ClassInfoDisclosure: {
		Short:    "see information they should not",
		Everyday: "The software reveals something it should keep private: an error message with too much detail, a file left readable, data returned to the wrong person. It is like a receptionist reading confidential details out loud to whoever asks.",
		Trigger:  "They ask in a way the software did not anticipate, and it answers with information meant for someone else or for nobody.",
		After:    "They use what they learn, such as account details, internal addresses or credentials, to plan or carry out a more damaging attack.",
		Cost:     costLeak,
	},
	brief.ClassDenialOfService: {
		Short:    "knock the service offline",
		Everyday: "The software can be made to crash, or to exhaust itself on pointless work. It is like one caller who can tie up every phone line so real customers cannot get through.",
		Trigger:  "They send a request built to make the software crash or burn through its memory or processing time.",
		After:    "They repeat it to keep the service down for as long as they like.",
		Cost:     costOutage,
	},
	brief.ClassPathTraversal: {
		Short:    "read or overwrite files they should not reach",
		Everyday: "The software is meant to give access to one folder, but accepts directions that lead out of it. It is like a visitor allowed into the lobby who asks for \"the lobby, then two doors back and down the stairs\" and is waved through.",
		Trigger:  "They ask for a file using a path that climbs out of the allowed folder, and the software follows it.",
		After:    "They read configuration files and stored passwords, or overwrite files the system depends on, which can lead to a full takeover.",
		Cost: []string{
			"Exposed files: configuration, credentials and stored documents can be read.",
			"Tampering: files the system relies on can be replaced.",
			"A route to deeper access, since what those files contain often unlocks other systems.",
		},
	},
	brief.ClassAuthBypass: {
		Short:    "get in without a valid login",
		Everyday: "The check that confirms who someone is can be skipped or fooled. It is like a door that opens if you push it a certain way, whether or not you have a key.",
		Trigger:  "They send a request shaped so that the login check passes without real credentials, or is never run.",
		After:    "They are inside as if they had logged in, and can do whatever a real user of that kind can do.",
		Cost: []string{
			"Unauthorised access to accounts and the data behind them.",
			"Actions taken in someone else's name, which are hard to tell from legitimate ones afterwards.",
			"Disclosure duties if personal data was reachable.",
		},
	},
	brief.ClassAuthorization: {
		Short:    "do things their account should not be allowed to do",
		Everyday: "The software confirms who you are but does not properly check what you are allowed to do. It is like a staff badge that opens every room in the building, not only your own office.",
		Trigger:  "Using an ordinary account, they request something that belongs to another user or is reserved for administrators, and the software allows it.",
		After:    "They read or change other people's data, or give themselves more rights.",
		Cost: []string{
			"One customer able to see or change another customer's data.",
			"Ordinary accounts performing administrator actions.",
			"Disclosure duties and loss of trust when the data is personal.",
		},
	},
	brief.ClassPrivilege: {
		Short:    "turn limited access into full control",
		Everyday: "Someone with a small amount of access can use this flaw to gain much more. It is like a visitor's pass that can be altered into a master key.",
		Trigger:  "Already on the system with limited rights, they run a program that abuses the flaw to gain the rights of an administrator.",
		Control:  true,
		After:    "With administrator rights they can read everything, switch off security tools, hide their tracks and stay as long as they like.",
		Cost: []string{
			"A small break-in becomes a full one: the limits that were containing an intruder stop working.",
			"Security tools and logs can be switched off or altered, so the intrusion is harder to notice and to investigate.",
			"The same data theft, ransomware and downtime risks as any full system takeover.",
		},
		Example: "PwnKit, disclosed in 2022, let any ordinary user become the administrator on most Linux systems. It had been present for over a decade.",
	},
	brief.ClassCrypto: {
		Short:    "weaken the encryption that protects your data",
		Everyday: "The scrambling that is supposed to keep data private or prove it is genuine is weaker than it should be. It is like a safe whose combination can be worked out in an afternoon.",
		Trigger:  "They capture protected data or signatures and use the weakness to unscramble or forge them. This usually needs a position where they can see the traffic.",
		After:    "They read information that was meant to be private, or pass off forged data as genuine.",
		Cost:     costLeak,
	},
	brief.ClassCertificate: {
		Short:    "impersonate a trusted server and read or change traffic",
		Everyday: "The software does not properly check the identity of the server it is talking to. It is like accepting anyone in a uniform as a police officer without looking at the badge.",
		Trigger:  "They place themselves between the software and the server it means to reach, for example on a shared network, and present a false identity that the software accepts.",
		After:    "They read and alter everything sent over that connection, including passwords and downloaded software.",
		Cost: []string{
			"Intercepted passwords and data that everyone believed were encrypted.",
			"Tampered downloads or updates, which can deliver malicious software.",
			"Loss of trust in every connection that software makes.",
		},
	},
	brief.ClassSSRF: {
		Short:    "use your server to reach internal systems",
		Everyday: "The software can be told to fetch something on the attacker's behalf, from places only it can reach. It is like persuading a trusted employee to go and fetch documents from a locked room for you.",
		Trigger:  "They give the software an address that points inside your network instead of to the outside world, and it fetches it for them.",
		After:    "They read internal services that were never meant to face the internet. In cloud environments this often includes the service that hands out access keys.",
		Cost: []string{
			"Internal systems exposed to an outsider through a server you trust.",
			"Stolen cloud access keys, which can open storage and databases directly.",
			"Disclosure duties when the data reached is personal.",
		},
		Example: "The Capital One breach of 2019 used a flaw of this kind to obtain cloud access keys and copy data on about 100 million customers.",
	},
	brief.ClassClientSide: {
		Short:    "run their own script in your users' browsers",
		Everyday: "A web page can be made to include script written by an attacker, which then runs in the browser of anyone who views it. It is like someone slipping their own flyer into your company's brochure, where readers assume you wrote it.",
		Trigger:  "They plant script in something the page will display, such as a comment, a link or a name. When a user opens the page, the script runs as if it came from the site.",
		After:    "The script acts as that user: it can steal their session, read what they can read, and perform actions in their name.",
		Cost: []string{
			"Hijacked user accounts, including administrators who view the affected page.",
			"Actions and transactions carried out in users' names.",
			"Damage to the trust users place in the site.",
		},
	},
	brief.ClassSmuggling: {
		Short:    "slip requests past your security checks",
		Everyday: "Two parts of the system disagree about where one request ends and the next begins. An attacker can hide a second request inside the first. It is like hiding a second letter inside an envelope so that only the inner one reaches the person at the desk.",
		Trigger:  "They send a request written so the front-end security layer sees one harmless request while the server behind it sees an extra, hidden one.",
		After:    "The hidden request skips the checks the front end would have applied, and can be made to affect other users' requests.",
		Cost: []string{
			"Security controls at the edge that silently stop protecting what is behind them.",
			"Other users' sessions or data exposed.",
			"Access to functions that were meant to be internal only.",
		},
	},
	brief.ClassXXE: {
		Short:    "read files from the server through a crafted document",
		Everyday: "The software reads XML documents and obeys instructions inside them to pull in other files. It is like a form that says \"attach the contents of the filing cabinet\" and a clerk who does it.",
		Trigger:  "They submit a document containing an instruction to include a file from the server, or to contact an internal address.",
		After:    "The software sends back the file's contents, or reaches into the internal network on their behalf.",
		Cost: []string{
			"Exposed files such as configuration and credentials.",
			"Internal systems probed through a server you trust.",
			"Sometimes an outage, from documents built to exhaust the server.",
		},
	},
	brief.ClassBackdoor: {
		Short:    "use a hidden way in that was planted in the software",
		Everyday: "This is not a mistake. Someone deliberately put a hidden entrance into the software before it reached you. It is like a lock that was built with a second keyhole only its maker knows about.",
		Trigger:  "Whoever planted it connects in the way only they know and is let in.",
		Control:  true, After: afterControl,
		Cost:    append([]string{"You are running software written partly by an attacker: nothing it does can be trusted until it is replaced."}, costControl[:3]...),
		Example: "In 2024 a backdoor was found in the xz compression library just before it reached most Linux systems. It would have let its author into servers through their remote-login service.",
	},
	brief.ClassPrototype: {
		Short:    "change how the application behaves from the outside",
		Everyday: "In some programming languages, objects inherit their default behaviour from a shared template. This flaw lets outside input alter that template, so everything built from it changes. It is like someone editing the master copy that every new document is made from.",
		Trigger:  "They send data with specially named fields that the application copies into the shared template.",
		After:    "Depending on the application, checks stop working, the service crashes, or the attacker's code runs.",
		Cost: []string{
			"Security checks bypassed across the whole application at once.",
			"Crashes and outages.",
			"In the worst case, a full takeover of the application.",
		},
	},
	brief.ClassRedirect: {
		Short:    "send your users to a site of their choosing",
		Everyday: "A link that really does start at your site can be made to end somewhere else. It is like a signpost on your premises that an outsider can point at their own door.",
		Trigger:  "They build a link to your site that forwards to theirs and send it to your users, who trust it because it begins with your address.",
		After:    "Users arrive at a convincing copy of your login page and hand over their passwords.",
		Cost: []string{
			"Phishing that borrows your organisation's name and address.",
			"Stolen user passwords.",
			"Damage to trust in links from your site.",
		},
	},
	brief.ClassCredentials: {
		Short:    "obtain passwords or keys the software uses",
		Everyday: "A password, key or access token is stored or sent in a way that others can read. It is like leaving the key under the doormat.",
		Trigger:  "They look in the place where the secret is exposed, such as a file, a log, or network traffic, and copy it.",
		After:    "They log in with it as the software or the user it belongs to. To the system, they look legitimate.",
		Cost: []string{
			"Access to whatever the stolen credential opens, with no alarm raised, because the login is valid.",
			"Every system sharing that credential is exposed too.",
			"The cost of finding and replacing every copy of the secret.",
		},
	},
	brief.ClassRace: {
		Short:    "win a timing race to get past a check",
		Everyday: "The software checks something and then acts on it a moment later. In between, an attacker can change what was checked. It is like showing a valid ticket at the gate, then swapping places with someone else before walking through.",
		Trigger:  "They repeat an action many times with precise timing until one attempt lands in the gap between the check and the action.",
		After:    "The software acts on something it never actually approved, which can mean reading or changing files, or gaining more rights.",
		Cost: []string{
			"Checks that can be beaten by persistence, so limited access becomes broader access.",
			"Changed or exposed files.",
		},
	},
}

// costByImpact is used when the kind of flaw is not classified: the severity
// rating still says what is at stake.
func costByImpact(c *brief.Conditions) []string {
	if c == nil {
		return []string{"The published data does not say what an attack achieves, so the cost cannot be described. Treat it as you would any flaw of its severity until more is known."}
	}
	var out []string
	if c.Confidentiality == "high" || c.Confidentiality == "low" {
		out = append(out, "Exposed information: data this software handles could be read by someone who should not see it.")
	}
	if c.Integrity == "high" || c.Integrity == "low" {
		out = append(out, "Tampering: data or behaviour could be changed without anyone approving it.")
	}
	if c.Availability == "high" || c.Availability == "low" {
		out = append(out, "Downtime: the software could be made to stop working.")
	}
	return out
}

// components says what common software is, for a reader who has never heard
// its name. A finding about "krb5-libs" means nothing until someone says it
// is how the system proves identities over a network.
var components = []struct {
	match []string
	what  string
}{
	{[]string{"openssl", "libssl", "libcrypto"}, "OpenSSL, the library most software uses to encrypt network connections"},
	{[]string{"gnutls", "libgnutls"}, "GnuTLS, a library used to encrypt network connections"},
	{[]string{"curl", "libcurl"}, "curl, a tool and library that programs use to fetch data from other servers"},
	{[]string{"glibc", "libc6", "libc-bin", "musl"}, "the C library, the foundation that nearly every program on the system is built on"},
	{[]string{"zlib", "libz"}, "zlib, a compression library built into a great deal of software"},
	{[]string{"sqlite", "libsqlite"}, "SQLite, a small database engine embedded in many applications"},
	{[]string{"python", "libpython"}, "Python, a programming language and the software that runs it"},
	{[]string{"bash"}, "Bash, the command shell used to run commands and scripts"},
	{[]string{"vim"}, "Vim, a text editor"},
	{[]string{"tar"}, "tar, the tool that packs and unpacks file archives"},
	{[]string{"gzip"}, "gzip, a file compression tool"},
	{[]string{"xz", "liblzma"}, "xz, a compression library and tool"},
	{[]string{"bzip2", "libbz2"}, "bzip2, a compression library and tool"},
	{[]string{"libxml2"}, "libxml2, a library that reads XML documents"},
	{[]string{"expat", "libexpat"}, "Expat, a library that reads XML documents"},
	{[]string{"krb5", "libkrb5", "libgssapi"}, "Kerberos, the system used to prove identities when logging in over a network"},
	{[]string{"systemd", "libsystemd", "libudev"}, "systemd, which starts and supervises services on the system"},
	{[]string{"pam", "libpam"}, "PAM, the system component that handles logins"},
	{[]string{"openssh", "libssh"}, "SSH, the software used for secure remote login"},
	{[]string{"sudo"}, "sudo, the tool that lets permitted users run commands as the administrator"},
	{[]string{"shadow", "passwd", "login"}, "the tools that manage user accounts and passwords"},
	{[]string{"coreutils"}, "the basic command-line tools every Linux system includes"},
	{[]string{"util-linux", "libmount", "libblkid", "libuuid", "libsmartcols"}, "util-linux, a set of basic system tools for disks and processes"},
	{[]string{"ncurses", "libtinfo"}, "ncurses, a library for text-based screens in a terminal"},
	{[]string{"pcre", "libpcre"}, "PCRE, a library that matches text patterns"},
	{[]string{"libarchive"}, "libarchive, a library that reads and writes archive files such as zip and tar"},
	{[]string{"gnupg", "gpg", "libgcrypt"}, "GnuPG, used to encrypt data and check digital signatures"},
	{[]string{"nghttp2", "libnghttp2"}, "nghttp2, a library that speaks HTTP/2, the protocol behind most web traffic"},
	{[]string{"openldap", "libldap"}, "OpenLDAP, used to look up users and groups in a company directory"},
	{[]string{"perl"}, "Perl, a programming language and the software that runs it"},
	{[]string{"busybox"}, "BusyBox, a single program that provides the basic command-line tools in small images"},
	{[]string{"apk-tools", "rpm", "dnf", "yum", "apt", "dpkg"}, "the package manager, which installs and updates software"},
	{[]string{"glib2", "libglib"}, "GLib, a general-purpose library many programs build on"},
	{[]string{"dbus", "libdbus"}, "D-Bus, which lets programs on the system talk to each other"},
	{[]string{"libgcc", "libstdc++", "libgomp", "gcc"}, "the compiler's support libraries, which most compiled programs need to run"},
	{[]string{"gawk", "sed", "grep", "findutils"}, "a basic text-processing tool used by scripts"},
	{[]string{"git"}, "Git, the version control tool"},
	{[]string{"nginx"}, "nginx, a web server"},
	{[]string{"httpd", "apache2"}, "the Apache web server"},
	{[]string{"nodejs"}, "Node.js, the software that runs JavaScript on servers"},
	{[]string{"openjdk", "java"}, "Java, a programming language and the software that runs it"},
	{[]string{"log4j"}, "Log4j, a logging library used by a great many Java applications"},
	{[]string{"urllib3", "requests"}, "a Python library that applications use to call other services over the web"},
	{[]string{"pip", "setuptools", "wheel"}, "a Python tool for installing software packages"},
	{[]string{"numpy"}, "NumPy, a Python library for numerical work, used by most data and AI software"},
	{[]string{"torch", "pytorch"}, "PyTorch, a framework for building and running AI models"},
	{[]string{"tensorflow"}, "TensorFlow, a framework for building and running AI models"},
	{[]string{"transformers"}, "Transformers, a library for running language and other AI models"},
	{[]string{"onnx"}, "ONNX, a format and runtime for AI models"},
	{[]string{"pillow"}, "Pillow, a Python library for reading and editing images"},
	{[]string{"flask", "django", "fastapi", "starlette"}, "a Python web framework that applications are built on"},
	{[]string{"jinja2"}, "Jinja, a library that builds web pages from templates"},
	{[]string{"pyyaml", "yaml"}, "a library that reads YAML configuration files"},
	{[]string{"cryptography"}, "a Python library for encryption"},
	{[]string{"protobuf", "grpc"}, "a library applications use to exchange data with each other"},
	{[]string{"libtiff", "libpng", "libjpeg", "libwebp"}, "a library that reads image files"},
	{[]string{"freetype"}, "FreeType, a library that draws fonts"},
	{[]string{"ca-certificates"}, "the list of authorities the system trusts to vouch for websites"},
}

// componentOf describes the affected software, or returns "".
func componentOf(pkgs []string) string {
	for _, p := range pkgs {
		name := strings.ToLower(p)
		// A Python library packaged by the distribution is named after the
		// library, not after Python.
		for _, prefix := range []string{"python3-", "python-", "py3-"} {
			if rest := strings.TrimPrefix(name, prefix); rest != name {
				if what := lookupComponent(rest); what != "" {
					return what
				}
			}
		}
		if what := lookupComponent(name); what != "" {
			return what
		}
	}
	return ""
}

func lookupComponent(name string) string {
	for _, c := range components {
		for _, m := range c.match {
			if startsWithWord(name, m) || startsWithWord(name, "lib"+m) {
				return c.what
			}
		}
	}
	return ""
}

// startsWithWord reports whether name is word, or word followed by something
// that is not a letter: "curl" matches "curl" and "curl-minimal", "zlib"
// matches "zlib1g", and "java" does not match "javascript-common".
func startsWithWord(name, word string) bool {
	if !strings.HasPrefix(name, word) {
		return false
	}
	if len(name) == len(word) {
		return true
	}
	next := name[len(word)]
	return next < 'a' || next > 'z'
}

// told is the non-specialist account of one vulnerability.
type told struct {
	Plain     string
	Component string
	Weakness  string
	Attack    []Step
	Cost      []string
	Example   string
}

// tell writes the account. exposure is who can reach the workload, and
// known says whether Krino knows where the image runs at all.
func tell(f finding.Finding, b brief.Brief, pkgs []string, exposure asset.Exposure) told {
	s, classified := stories[b.Weakness.Class]
	c := b.Conditions
	t := told{Component: componentOf(pkgs), Example: s.Example}

	// The weakness, in everyday terms.
	if classified {
		t.Weakness = s.Everyday
	} else {
		t.Weakness = "The published information does not say what kind of mistake this is, only how serious it is rated. Krino can tell you what an attack needs and what is at stake, but not how the flaw works."
	}

	// The one-line risk.
	short := s.Short
	if short == "" {
		short = b.Impact.Gives
	}
	if short == "" {
		short = "misuse this software"
	}
	t.Plain = who(c) + " could " + short + needsWhat(c) + "."

	// The attack, one stage at a time.
	t.Attack = append(t.Attack, Step{"Find a way to reach it", reach(c, exposure)})
	t.Attack = append(t.Attack, Step{"Get past the front door", door(c)})
	trigger := s.Trigger
	if trigger == "" {
		trigger = "They send input built to set the flaw off. How that works for this flaw is not described in the published data."
	}
	switch b.Exploited.Level {
	case "active":
		trigger += " Attackers are doing this today: ready-made tools for it are in use."
	case "poc":
		trigger += " Working attack code for this flaw is published, so this step takes little skill."
	default:
		trigger += " No ready-made attack code is known to be public, so today this step takes real skill."
	}
	if c != nil && c.Complexity == "high" {
		trigger += " It does not work every time: it depends on conditions the attacker cannot fully control."
	}
	t.Attack = append(t.Attack, Step{"Set off the flaw", trigger})
	after := s.After
	if after == "" {
		after = "What they can do next depends on what the flaw gives them, which the published data does not fully describe."
	}
	if s.Control && b.Impact.As != "" {
		after += " Here the program runs as " + b.Impact.As + "."
	}
	t.Attack = append(t.Attack, Step{"Use what they gained", after})

	// The cost, in the organisation's terms.
	if classified {
		t.Cost = append(t.Cost, s.Cost...)
	} else {
		t.Cost = costByImpact(c)
	}
	return t
}

// who names the attacker by what they need to start with.
func who(c *brief.Conditions) string {
	if c == nil {
		return "An attacker"
	}
	switch c.AttackVector {
	case "network":
		switch c.PrivilegesRequired {
		case "low":
			return "Someone with an ordinary account"
		case "high":
			return "Someone who already has administrator access"
		}
		return "Anyone who can reach this software over the network"
	case "adjacent":
		return "Someone on the same local network"
	case "local":
		return "Someone who is already on the system"
	case "physical":
		return "Someone with physical access to the machine"
	}
	return "An attacker"
}

// needsWhat is the condition that most limits the attack, for the one-liner.
func needsWhat(c *brief.Conditions) string {
	if c == nil {
		return ""
	}
	if c.UserInteraction != "" && c.UserInteraction != "none" {
		return ", if they can get a person or a program to open something they prepared"
	}
	if c.AttackVector == "network" && c.PrivilegesRequired == "none" {
		return ", without needing a password"
	}
	return ""
}

func reach(c *brief.Conditions, exposure asset.Exposure) string {
	if c == nil {
		return "The published data does not say how an attacker reaches this flaw."
	}
	switch c.AttackVector {
	case "network":
		s := "Attackers do not pick targets one by one. They run automated scans that sweep the internet for anything running the affected software, and attack whatever answers."
		switch exposure {
		case asset.ExposureInternet:
			s += " This workload is reachable from the internet, so it would turn up in those scans."
		case asset.ExposureCluster:
			s += " This workload is only reachable from inside the cluster, so an attacker would first need a foothold there, for example another application that has already been broken into."
		case asset.ExposureNone, asset.ExposureLocal:
			s += " Nothing routes outside traffic to this workload, so an attacker would first have to get inside your environment another way."
		default:
			s += " Krino does not know whether this software is reachable from outside, because the image was scanned on its own."
		}
		return s
	case "adjacent":
		return "The attacker has to be on the same local network as the system, for example through a compromised machine nearby or a shared wireless network."
	case "local":
		return "This flaw cannot be used from outside. The attacker first has to get onto the system some other way: a stolen password, another flaw, or software that was already compromised. Flaws like this are the second step of a break-in, not the first."
	case "physical":
		return "The attacker has to be physically at the machine."
	}
	return "The published data does not say how an attacker reaches this flaw."
}

func door(c *brief.Conditions) string {
	if c == nil {
		return "The published data does not say whether an account or another person's action is needed."
	}
	var s string
	switch c.PrivilegesRequired {
	case "none":
		s = "No password or account is needed."
	case "low":
		s = "They need an ordinary user account first. Stolen and guessed passwords are the usual way to get one."
	case "high":
		s = "They need an administrator account first, which limits this to someone who has already broken in deeply, or to an insider."
	}
	switch c.UserInteraction {
	case "none":
		s += " Nobody has to click or open anything. The attacker deals with the software directly."
	case "required", "active", "passive":
		s += " They need a person, or a program acting for one, to open something they prepared: a file, a link, or a connection to a server they control. This is what phishing emails are for."
	}
	return strings.TrimSpace(s)
}

// attackHeading is the heading for the attack section, which changes with
// how real the threat is.
func attackHeading(level string) string {
	switch level {
	case "active":
		return "How attackers are using it"
	case "poc":
		return "How an attacker would use it"
	}
	return "How an attacker could use it"
}

// componentSentence introduces the affected software.
func componentSentence(component string) string {
	if component == "" {
		return ""
	}
	return "This flaw is in " + component + "."
}
