package explain

import (
	"fmt"
	"strings"
	"time"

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

// Rating is one line of what a flaw's published rating says is at stake.
type Rating struct {
	What  string `json:"what"`
	Level string `json:"level"`
}

// Specific is one particular of this flaw, as distinct from its kind.
type Specific struct {
	Label string `json:"label"`
	Text  string `json:"text"`
	// Quoted marks text copied from the record: third-party words, shown as
	// a quotation.
	Quoted bool `json:"quoted,omitempty"`
}

// stakes is what a flaw puts at risk, from its own rating.
//
// The kind of flaw says how it works; the rating says what this one can do.
// They are not the same thing. Most memory flaws are rated as able to crash
// a program and nothing more, and telling a reader that such a flaw "could
// let an attacker take over the program" because some memory flaws do would
// be wrong about the one in front of them.
type stakes struct {
	Kind  string // takeover, outage, leak, tamper, limited, or "" when unrated
	Short string
	After string
	Cost  []string
	Rated []Rating
}

// general is true for kinds of flaw whose outcome varies from one to the
// next, so the rating decides the consequence.
func general(c brief.Class) bool {
	switch c {
	case brief.ClassMemoryCorruption, brief.ClassCodeExecution, brief.ClassCommandInjection, brief.ClassInjection, brief.ClassPrototype,
		brief.ClassUnknown, brief.ClassRace, brief.ClassMemoryRead, brief.ClassDenialOfService, brief.ClassInfoDisclosure:
		return true
	}
	return false
}

func level(v string) string {
	switch v {
	case "high":
		return "Yes, fully"
	case "low":
		return "Partly"
	case "none":
		return "No"
	}
	return "Not rated"
}

func stakesOf(c *brief.Conditions, class brief.Class, s classStory, classified bool) stakes {
	st := stakes{Short: s.Short, After: s.After, Cost: s.Cost}
	if c == nil {
		return st
	}
	st.Rated = []Rating{
		{"Read data they should not", level(c.Confidentiality)},
		{"Change data or how it behaves", level(c.Integrity)},
		{"Stop it working", level(c.Availability)},
	}
	if c.ScopeChanged {
		st.Rated = append(st.Rated, Rating{"Reach beyond this program", "Yes: other parts of the system can be affected"})
	}
	ci, in, av := c.Confidentiality, c.Integrity, c.Availability
	switch {
	case ci == "high" && in == "high":
		st.Kind = "takeover"
	case (ci == "none" || ci == "") && (in == "none" || in == "") && av != "none" && av != "":
		st.Kind = "outage"
	case ci != "none" && ci != "" && (in == "none" || in == ""):
		st.Kind = "leak"
	case in != "none" && in != "" && (ci == "none" || ci == ""):
		st.Kind = "tamper"
	default:
		st.Kind = "limited"
	}
	if classified && !general(class) {
		return st // the kind of flaw already says what it does
	}
	switch st.Kind {
	case "takeover":
		if st.Short == "" || !s.Control {
			st.Short = "take over the program"
			if av != "none" {
				st.Short = "take over the program, or crash it"
			}
		}
		st.After, st.Cost = afterControl, costControl
	case "outage":
		st.Short = "crash the program or make it stop responding"
		if av == "low" {
			st.Short = "slow the program down or interrupt it"
		}
		st.After = "They repeat it to keep the program down for as long as they like. For this flaw that is the extent of it: its rating says no data is read and none is changed."
		st.Cost = costOutage
	case "leak":
		st.Short = "read data this software handles that they should not see"
		if ci == "low" {
			st.Short = "see a limited amount of information they should not"
		}
		if av != "none" && av != "" {
			st.Short += ", and may crash it"
		}
		st.After = "They collect what leaks and look through it for passwords, keys and other people's data, then use those to log in as someone else or to plan a more damaging attack."
		st.Cost = costLeak
	case "tamper":
		st.Short = "change data or behaviour they should not be able to"
		if in == "low" {
			st.Short = "make limited changes they should not be able to"
		}
		st.After = "They alter what the software stores or how it behaves. The damage depends on what relies on that: a changed setting, a forged record, or a check that no longer works."
		st.Cost = []string{
			"Data or settings changed without anyone approving it, which the business then relies on.",
			"Security checks that can be made to give the wrong answer.",
			"The time it takes to find what was changed and put it right.",
		}
	default:
		st.Short = "read and change a limited part of what this software handles"
		st.After = "They gain a limited foothold: some information they should not have, some changes they should not be able to make. Limited flaws are usually combined with others to go further."
		st.Cost = []string{
			"A limited amount of information exposed or changed.",
			"A stepping stone: flaws like this are most often used together with another to reach something more valuable.",
		}
		if av != "none" && av != "" {
			st.Cost = append(st.Cost, "Interruptions to the service.")
		}
	}
	return st
}

// told is the non-specialist account of one vulnerability.
type told struct {
	Plain string
	// Official says, when the official record is thin, exactly what it does
	// and does not contain, so the reader knows which parts of what follows
	// are published fact and which are Krino's own explanation.
	Official  string
	Component string
	About     string
	Mistake   string
	Weakness  string
	Specifics []Specific
	Attack    []Step
	Cost      []string
	Rated     []Rating
	Example   string
}

// tell writes the account of one vulnerability from four things: what the
// record says about this flaw in particular, the exact mistake it is, what
// its rating says it can do, and what the affected software is for.
func tell(f finding.Finding, b brief.Brief, pkgs []string, exposure asset.Exposure, now time.Time) told {
	class, classified := stories[b.Weakness.Class]
	c := b.Conditions
	pkgType := ""
	if f.Package != nil {
		pkgType = f.Package.Type
	}
	comp := componentOf(pkgs, pkgType)
	flaw, _, exact := flawFor(f.Weaknesses)
	facts := readRecord(recordText(f))
	st := stakesOf(c, b.Weakness.Class, class, classified)
	described := exact || classified

	t := told{About: comp.Role.Care, Rated: st.Rated}
	t.Official = official(recordText(f) != "", c != nil, described)
	switch {
	case comp.What != "":
		t.Component = "This flaw is in " + comp.What + "."
	case len(pkgs) > 0:
		t.Component = "This flaw is in " + pkgs[0] + "."
	}

	// The mistake, as exactly as the record names it.
	switch {
	case exact:
		t.Mistake, t.Weakness = flaw.Name, flaw.Like
	case classified:
		t.Weakness = class.Everyday
		if !strings.HasPrefix(b.Weakness.Name, "flaw ") {
			t.Mistake = b.Weakness.Name
		}
	default:
		t.Weakness = unnamed(c, f, st)
	}
	if described && st.Kind == "outage" && (class.Control || b.Weakness.Class == brief.ClassMemoryRead) {
		t.Weakness += " Mistakes of this kind sometimes let an attacker do more than crash a program. This one is rated as able to stop it and nothing else."
	}

	// The one-line risk.
	if st.Short != "" {
		t.Plain = who(c) + " could " + st.Short + needsWhat(c) + "."
	} else {
		t.Plain = "There is a known flaw in this software, but what an attacker could do with it has not been published yet. " + comp.Role.Typical
	}

	// What is particular to this flaw.
	t.Specifics = specifics(f, facts, pkgType, now)

	// The attack, one stage at a time.
	t.Attack = append(t.Attack, Step{"Find a way to reach it", reach(c, exposure)})

	deliver := comp.Role.Reach
	if d := door(c); d != "" {
		deliver += " " + d
	}
	if facts.Supply != "" {
		deliver += " For this flaw the record names what they supply: “" + facts.Supply + "”."
	}
	t.Attack = append(t.Attack, Step{"Get their data to the weak spot", deliver})

	var trigger string
	switch {
	case exact:
		trigger = flaw.How
	case classified:
		trigger = class.Trigger
	default:
		trigger = "Exactly how this flaw is set off has not been published. That is common early on, and it does not last: once a fix is released, attackers compare the old and new versions to find the mistake for themselves."
	}
	if facts.Trigger != "" {
		trigger += " The record says this one happens “" + facts.Trigger + "”."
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

	after := st.After
	if after == "" {
		after = "What an attacker gains from this one has not been published yet. The section on cost, below, says what flaws in software like this usually lead to."
	}
	if facts.Leads != "" {
		after += " The record puts it this way: “" + facts.Leads + "”."
	}
	if (st.Kind == "takeover" || (st.Kind == "" && class.Control)) && b.Impact.As != "" {
		after += " Here the program runs as " + b.Impact.As + "."
	}
	t.Attack = append(t.Attack, Step{"Use what they gained", after})

	// The cost, in the organisation's terms.
	t.Cost = append(t.Cost, st.Cost...)
	if len(t.Cost) == 0 {
		t.Cost = []string{
			"The publisher has not yet said what an attack achieves, so the likely cost is judged from what this software does. " + comp.Role.Typical,
			"Unrated does not mean harmless. Early records are often incomplete, and are filled in later, sometimes with worse news.",
		}
	}
	// A famous case illustrates a kind of flaw only when this one can do
	// the same kind of damage.
	if classified && (st.Kind == "takeover" || st.Kind == "" || !general(b.Weakness.Class) ||
		(st.Kind == "leak" && b.Weakness.Class == brief.ClassMemoryRead)) {
		t.Example = class.Example
	}
	return t
}

// unnamed explains a flaw whose record does not say what kind of mistake it
// is. There is still a good deal to say: what the software is for, what an
// attack needs, and what the rating says is at stake.
func unnamed(c *brief.Conditions, f finding.Finding, st stakes) string {
	if c == nil {
		s := "Going by what this software does and how flaws in software like it are normally used, here is what there is to understand."
		if f.Severity != "" && f.Severity != finding.SeverityUnknown {
			s += " The vendor rates it " + string(f.Severity) + "."
		}
		return s
	}
	s := "What is known is what an attack needs and what is at stake."
	switch st.Kind {
	case "takeover":
		s += " Its rating says a successful attack could read and change everything this software handles, which usually means control of the program."
	case "outage":
		s += " Its rating says a successful attack stops the software working, and does not read or change data."
	case "leak":
		s += " Its rating says a successful attack exposes information, and does not change it."
	case "tamper":
		s += " Its rating says a successful attack changes data or behaviour, and does not expose information."
	default:
		s += " Its rating says a successful attack gives limited access to what this software handles."
	}
	return s
}

// official states plainly what the official record lacks, when it lacks
// something a reader would expect. Saying so is not the end of the
// explanation; it is the line between what was published and what Krino
// adds from what it knows about the software and about flaws of this sort.
func official(hasText, rated, named bool) string {
	ours := " The explanation that follows is Krino's own, based on what this software does and how flaws in software like it are normally used."
	switch {
	case !hasText && !rated && !named:
		return "Nothing has been published officially about how this flaw works: no description, no rating and no flaw type." + ours
	case !named && hasText && rated:
		return "The official record describes and rates this flaw but does not say what kind of mistake it is." + ours
	case !named && rated:
		return "The official record rates this flaw but gives no description and does not say what kind of mistake it is." + ours
	case !named:
		return "The official record describes this flaw but gives no rating and does not say what kind of mistake it is." + ours
	case !hasText:
		return "The official record names the type of flaw but gives no description of this one. How it works is explained below from that type and from what this software does."
	}
	return ""
}

// specifics lists what is particular to this flaw: what its record says,
// how long it has been known, and what is known about its use.
func specifics(f finding.Finding, facts recordFacts, pkgType string, now time.Time) []Specific {
	var out []Specific
	add := func(label, text string, quoted bool) {
		if text != "" {
			out = append(out, Specific{label, text, quoted})
		}
	}
	add("The part of the code involved", facts.Where, true)
	add("What sets it off", facts.Trigger, true)
	add("What the attacker supplies", facts.Supply, true)
	add("What the record says it leads to", facts.Leads, true)
	for _, l := range facts.Limits {
		add("When it applies", l, true)
	}
	if facts.FixedIn != "" {
		note := "version " + facts.FixedIn + " of the original project"
		if isOS(pkgType) {
			note += ". Your operating system vendor applies the same fix to its own package, which keeps a different version number"
		}
		add("Fixed in", note, false)
	}
	if p := f.VulnPublished; !p.IsZero() && p.Before(now) {
		add("Publicly known since", p.Format("January 2006")+" ("+ago(now.Sub(p))+")", false)
	}
	if f.Threat.KEV {
		s := "Yes, according to CISA"
		if a := f.Threat.KEVAddedAt; !a.IsZero() {
			s += ", which listed it in " + a.Format("January 2006")
		}
		add("Used in real attacks", s, false)
		if f.Threat.KEVRansomware {
			add("Used by ransomware groups", "Yes, according to CISA", false)
		}
	}
	return out
}

// recordText is the best description available for a finding.
func recordText(f finding.Finding) string {
	if f.VulnSummary != "" {
		return f.VulnSummary
	}
	if f.Feed == "redhat-vex" && f.Title != "" {
		return f.Title
	}
	return f.VulnTitle
}

func ago(d time.Duration) string {
	days := int(d.Hours() / 24)
	switch {
	case days < 2:
		return "this week"
	case days < 60:
		return fmt.Sprintf("%d days ago", days)
	case days < 730:
		return fmt.Sprintf("%d months ago", days/30)
	}
	return fmt.Sprintf("%d years ago", days/365)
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
		if opensFile(c) {
			return "Someone who can get a file they prepared opened on this system"
		}
		return "Someone who is already on the system"
	case "physical":
		return "Someone with physical access to the machine"
	}
	return "An attacker"
}

// opensFile is the common case of a flaw rated "local" that needs no access
// at all: the victim, or a program acting for them, opens the attacker's
// file. The attacker is never on the system.
func opensFile(c *brief.Conditions) bool {
	return c != nil && c.AttackVector == "local" && c.PrivilegesRequired == "none" && c.UserInteraction != "" && c.UserInteraction != "none"
}

// needsWhat is the condition that most limits the attack, for the one-liner.
func needsWhat(c *brief.Conditions) string {
	if c == nil {
		return ""
	}
	if opensFile(c) {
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
	where := func() string {
		switch exposure {
		case asset.ExposureInternet:
			return " This workload is reachable from the internet, so it would turn up in those scans."
		case asset.ExposureCluster:
			return " This workload is only reachable from inside the cluster, so an attacker would first need a foothold there, for example another application that has already been broken into."
		case asset.ExposureNone, asset.ExposureLocal:
			return " Nothing routes outside traffic to this workload, so an attacker would first have to get inside your environment another way."
		}
		return " Krino does not know whether this software is reachable from outside, because the image was scanned on its own."
	}
	if c == nil {
		return "How an attacker would reach this flaw has not been published. Until it is, assume the usual way: attackers scan the internet for systems running affected software and try whatever is known against them." + where()
	}
	switch c.AttackVector {
	case "network":
		return "Attackers do not pick targets one by one. They run automated scans that sweep the internet for anything running the affected software, and attack whatever answers." + where()
	case "adjacent":
		return "The attacker has to be on the same local network as the system, for example through a compromised machine nearby or a shared wireless network."
	case "local":
		if opensFile(c) {
			return "This flaw is not attacked over the network directly. It is set off when a person, or a program working for them, opens something the attacker prepared: an email attachment, a download, a file in a shared folder or a code repository. The attacker never needs to be on the system."
		}
		return "This flaw cannot be used from outside. The attacker first has to get onto the system some other way: a stolen password, another flaw, or software that was already compromised. Flaws like this are the second step of a break-in, not the first."
	case "physical":
		return "The attacker has to be physically at the machine."
	}
	return "How an attacker would reach this flaw is not stated in its record." + where()
}

func door(c *brief.Conditions) string {
	if c == nil {
		return ""
	}
	var s string
	switch c.PrivilegesRequired {
	case "none":
		s = "For this flaw no password or account is needed."
	case "low":
		s = "For this flaw they need an ordinary user account first. Stolen and guessed passwords are the usual way to get one."
	case "high":
		s = "For this flaw they need an administrator account first, which limits it to someone who has already broken in deeply, or to an insider."
	}
	switch c.UserInteraction {
	case "none":
		s += " Nobody has to click or open anything."
	case "required", "active", "passive":
		s += " They also need a person, or a program acting for one, to open what they prepared. This is what phishing emails are for."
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
