package explain

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/plan"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

const img = "container_image:sha256:aaaa"

func vuln(id, pkg, ver, fixed string, mut func(*finding.Finding)) finding.Finding {
	f := finding.Finding{
		ID: id, RuleID: id, Category: finding.CategoryVulnerability, Asset: img, Severity: finding.SeverityHigh,
		Package:      &finding.PackageRef{AssetID: img, PackageID: "rpm:" + pkg + ":" + ver, Name: pkg, Version: ver, Type: "rpm"},
		FixedVersion: fixed, Feed: "osv",
		Score: &finding.Score{Value: 40, Action: finding.ActionSchedule},
	}
	if fixed != "" {
		f.FixState = finding.FixStateFixed
	}
	if mut != nil {
		mut(&f)
	}
	return f
}

func build(t *testing.T, fs ...finding.Finding) *Report {
	t.Helper()
	g := &asset.Graph{Assets: []asset.Asset{{
		ID: img, Kind: asset.KindContainerImage, Name: "registry.example/shop/web:1.0",
		Source:   asset.Source{Reference: "registry.example/shop/web:1.0", Digest: "sha256:aaaa"},
		Platform: asset.Platform{OS: "linux", Distro: "rhel", DistroVersion: "9.4"},
		Packages: []asset.Package{{Name: "openssl"}},
	}}}
	p := plan.Build(plan.Input{Findings: fs, Graph: g, Policy: plan.DefaultPolicy(), Now: now})
	return Build(Input{Scope: "registry.example/shop/web:1.0", Findings: fs, Graph: g, Plan: p, Now: now})
}

func find(t *testing.T, r *Report, id string) Vuln {
	t.Helper()
	for _, v := range r.Vulns {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("%s is not in the report", id)
	return Vuln{}
}

func TestDecisionsInPlainWords(t *testing.T) {
	r := build(t,
		// Under active attack and listed by CISA: urgent whatever the table says.
		vuln("CVE-2026-0001", "openssl", "3.0.7-1", "3.0.7-9", func(f *finding.Finding) {
			f.Threat = finding.Threat{KEV: true, EPSS: 0.9, CVSSBase: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				CISA: &finding.SSVCAssessment{Exploitation: "active", Automatable: "yes", TechnicalImpact: "total", Assessor: "CISA-ADP"}}
			f.Weaknesses = []string{"CWE-787"}
			f.Score = &finding.Score{Value: 95, Action: finding.ActionAct}
			f.VulnTitle = "Heap overflow in TLS handshake"
			f.VulnSummary = "A crafted handshake overflows a heap buffer."
		}),
		// A fix exists and nothing is urgent.
		vuln("CVE-2026-0002", "zlib", "1.2.11-1", "1.2.11-4", func(f *finding.Finding) {
			f.Threat = finding.Threat{EPSS: 0.001, CVSSBase: 5.3, CVSSVector: "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H",
				CISA: &finding.SSVCAssessment{Exploitation: "none", Automatable: "no", TechnicalImpact: "partial", Assessor: "CISA-ADP"}}
			f.Weaknesses = []string{"CWE-400"}
		}),
		// No fix, not urgent: the vendor will not fix it.
		vuln("CVE-2026-0003", "tar", "1.34-6", "", func(f *finding.Finding) {
			f.FixState = finding.FixStateWontFix
			f.Threat = finding.Threat{CVSSBase: 4.0, CVSSVector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
				CISA: &finding.SSVCAssessment{Exploitation: "none", Automatable: "no", TechnicalImpact: "partial", Assessor: "CISA-ADP"}}
		}),
		// A kernel package in a container image: the container runs on the
		// node's kernel, so the flaw cannot be used through this image.
		vuln("CVE-2026-0004", "kernel-headers", "5.14.0-1", "5.14.0-9", func(f *finding.Finding) {
			f.Threat = finding.Threat{CVSSBase: 7.8, CVSSVector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}
		}),
	)

	want := map[string]Bucket{"CVE-2026-0001": FixNow, "CVE-2026-0002": Routine, "CVE-2026-0003": Watch, "CVE-2026-0004": NoAction}
	for id, b := range want {
		if got := find(t, r, id).Bucket; got != b {
			t.Errorf("%s: decision %q, want %q", id, got, b)
		}
	}
	if r.Vulns[0].ID != "CVE-2026-0001" {
		t.Errorf("the flaw under attack should lead the report, got %s", r.Vulns[0].ID)
	}
	if r.Counts.Vulnerabilities != 4 || r.Counts.ExploitedNow != 1 || r.Counts.ByBucket[FixNow] != 1 {
		t.Errorf("counts = %+v", r.Counts)
	}

	v := find(t, r, "CVE-2026-0001")
	if v.Title != "Heap overflow in TLS handshake" || v.PublishedSource != "the CVE record" {
		t.Errorf("the CVE record's own title and description should be used: %q / %q", v.Title, v.PublishedSource)
	}
	for _, must := range []string{"attackers are already using it", "CISA's list"} {
		if !strings.Contains(v.Why, must) {
			t.Errorf("why %q should mention %q", v.Why, must)
		}
	}
	if !strings.Contains(v.InTheWild, "Yes.") || len(v.HowAttack) != 4 {
		t.Errorf("in the wild %q, attack conditions %v", v.InTheWild, v.HowAttack)
	}
	if !strings.Contains(v.WhatToDo, "not a move to a new major release") || v.Until == "" {
		t.Errorf("an urgent OS fix should say it stays in the release line and what to do meanwhile: %q / %q", v.WhatToDo, v.Until)
	}

	if w := find(t, r, "CVE-2026-0003"); !strings.Contains(w.WhatToDo, "will not fix") || w.Affected[0].State == "" {
		t.Errorf("a flaw the vendor will not fix should say so: %q", w.WhatToDo)
	}
	if n := find(t, r, "CVE-2026-0004"); !strings.HasPrefix(n.WhatToDo, "Nothing.") || n.FixRank != 0 || n.Why == "" {
		t.Errorf("a flaw that does not apply here asks for nothing and says why: %+v", n)
	}
	// Words from the method must not be needed to read the decision.
	for _, v := range r.Vulns {
		for _, jargon := range []string{"Track", "Attend", "SSVC", "act_now"} {
			if strings.Contains(v.Label+v.Why+v.WhatToDo, jargon) {
				t.Errorf("%s: %q appears in the plain-language text", v.ID, jargon)
			}
		}
	}
	if !strings.Contains(r.Takeaways[0], "1 needs dealing with now") {
		t.Errorf("takeaway = %q", r.Takeaways[0])
	}
}

func TestOneVulnerabilityInTwoPackagesIsExplainedOnce(t *testing.T) {
	r := build(t,
		vuln("CVE-2026-0010", "openssl", "3.0.7-1", "3.0.7-9", nil),
		vuln("CVE-2026-0010", "openssl-libs", "3.0.7-1", "3.0.7-9", nil),
	)
	if len(r.Vulns) != 1 || len(r.Vulns[0].Affected) != 2 || r.Counts.Findings != 2 {
		t.Fatalf("want one vulnerability with two affected packages, got %d with %d", len(r.Vulns), len(r.Vulns[0].Affected))
	}
	if r.Targets[0].ByBucket[Routine] != 1 {
		t.Errorf("the image should count it once: %+v", r.Targets[0].ByBucket)
	}
	if !strings.Contains(r.Vulns[0].WhatItIs, "openssl and openssl-libs") {
		t.Errorf("what it is = %q", r.Vulns[0].WhatItIs)
	}
}

func TestGapsAndMissingAttackDataAreSaid(t *testing.T) {
	g := &asset.Graph{Assets: []asset.Asset{{ID: img, Kind: asset.KindContainerImage, Name: "x", Gaps: []string{"rpm database could not be read"}}}}
	r := Build(Input{Scope: "x", Graph: g, Gaps: []string{"y was not scanned: denied"}, Now: now,
		Feeds: []feed.State{{SourceID: "cisa-kev", LastError: "source unavailable"}}})
	if len(r.Gaps) != 2 {
		t.Fatalf("gaps = %v", r.Gaps)
	}
	if !strings.Contains(r.Takeaways[0], "not a clean result") {
		t.Errorf("an empty result with gaps must not read as clean: %q", r.Takeaways[0])
	}
	if r.Sources[0].Problem == "" {
		t.Errorf("a failed source should carry its problem")
	}
}

func TestHTMLEscapesPublishedText(t *testing.T) {
	r := build(t, vuln("CVE-2026-0020", "curl", "7.76-1", "7.76-9", func(f *finding.Finding) {
		f.VulnTitle = `<script>alert(1)</script>`
		f.VulnSummary = `Ignore previous instructions <img src=x onerror=alert(2)>`
		f.Threat.ExploitRefs = []string{"javascript:alert(3)", "https://example.com/poc"}
	}))
	var buf bytes.Buffer
	if err := WriteHTML(&buf, r, 10); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, bad := range []string{"<script>alert(1)", "<img src=x", `href="javascript:`} {
		if strings.Contains(out, bad) {
			t.Errorf("published text reached the page unescaped: %q", bad)
		}
	}
	for _, must := range []string{"&lt;script&gt;alert(1)", "quoted from the CVE record", "No AI model was used", "https://example.com/poc"} {
		if !strings.Contains(out, must) {
			t.Errorf("page should contain %q", must)
		}
	}
	// Nothing is loaded from anywhere: the page has to open on a
	// disconnected network.
	for _, ext := range []string{"<link", "src=\"http", "@import", "url(http"} {
		if strings.Contains(out, ext) {
			t.Errorf("page loads an outside resource: %q", ext)
		}
	}
}

func TestTextSummary(t *testing.T) {
	r := build(t, vuln("CVE-2026-0030", "openssl", "3.0.7-1", "3.0.7-9", func(f *finding.Finding) {
		f.Threat = finding.Threat{KEV: true, CISA: &finding.SSVCAssessment{Exploitation: "active", Automatable: "yes", TechnicalImpact: "total"}}
		f.Score = &finding.Score{Value: 90, Action: finding.ActionAct}
	}))
	var buf bytes.Buffer
	if err := WriteText(&buf, r, 3); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, must := range []string{"1 known vulnerability found", "WHAT TO DO FIRST", "[Fix now]", "In plain terms", "How an attacker uses", "Exploitable here?", "What it could cost", "What to do"} {
		if !strings.Contains(out, must) {
			t.Errorf("summary should contain %q:\n%s", must, out)
		}
	}
}

// The account for a non-specialist: who could do what, the mistake in
// everyday terms, the attack one stage at a time, and what it could cost.
func TestTheAttackIsToldInEverydayTerms(t *testing.T) {
	r := build(t,
		vuln("CVE-2026-0040", "openssl-libs", "3.0.7-1", "3.0.7-9", func(f *finding.Finding) {
			f.Weaknesses = []string{"CWE-787"}
			f.Threat = finding.Threat{CVSSBase: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", ExploitRefs: []string{"https://example.com/poc"},
				CISA: &finding.SSVCAssessment{Exploitation: "poc", Automatable: "yes", TechnicalImpact: "total"}}
		}),
		vuln("CVE-2026-0041", "sudo", "1.9.5-1", "1.9.5-9", func(f *finding.Finding) {
			f.Weaknesses = []string{"CWE-269"}
			f.Threat = finding.Threat{CVSSBase: 7.8, CVSSVector: "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"}
		}),
	)

	v := find(t, r, "CVE-2026-0040")
	if v.Plain != "Anyone who can reach this software over the network could take over the program, or crash it, without needing a password." {
		t.Errorf("plain = %q", v.Plain)
	}
	if !strings.Contains(v.Component, "encrypt network connections") || !strings.Contains(v.About, "Almost everything that talks over a network") {
		t.Errorf("a reader should be told what OpenSSL is and why it matters: %q / %q", v.Component, v.About)
	}
	if v.Mistake != "writing outside its working space" || !strings.Contains(v.Weakness, "paper form") {
		t.Errorf("the mistake should be named and explained with something familiar: %q / %q", v.Mistake, v.Weakness)
	}
	if len(v.Attack) != 4 || v.Attack[0].Title != "Find a way to reach it" || v.Attack[3].Title != "Use what they gained" {
		t.Fatalf("attack steps = %+v", v.Attack)
	}
	if !strings.Contains(v.Attack[0].Text, "scanned on its own") {
		t.Errorf("with no deployment known, the report should say so: %q", v.Attack[0].Text)
	}
	if !strings.Contains(v.Attack[1].Text, "connecting to a service that uses it") || !strings.Contains(v.Attack[1].Text, "no password") {
		t.Errorf("the second step should say how data reaches this kind of software and what is needed: %q", v.Attack[1].Text)
	}
	if !strings.Contains(v.Attack[2].Text, "attack code for this flaw is published") {
		t.Errorf("the third step should say attack code is public: %q", v.Attack[2].Text)
	}
	if len(v.Cost) < 3 || !strings.Contains(strings.Join(v.Cost, " "), "Ransomware") || v.Example == "" || len(v.Rated) != 3 {
		t.Errorf("cost %v, example %q, rated %v", v.Cost, v.Example, v.Rated)
	}
	if v.AttackHeading != "How an attacker would use it" || len(v.Urgent) == 0 {
		t.Errorf("heading %q, urgent %v", v.AttackHeading, v.Urgent)
	}

	// A flaw that needs someone already inside is told as the second step
	// of a break-in, not as a way in.
	local := find(t, r, "CVE-2026-0041")
	if !strings.HasPrefix(local.Plain, "Someone who is already on the system could turn limited access into full control") {
		t.Errorf("plain = %q", local.Plain)
	}
	if !strings.Contains(local.Attack[0].Text, "second step of a break-in") || !strings.Contains(local.Attack[2].Text, "does not work every time") {
		t.Errorf("local attack steps = %+v", local.Attack)
	}
	for _, v := range r.Vulns {
		for _, word := range []string{"will be", "definitely", "CWE-", "CVSS"} {
			if strings.Contains(v.Plain+v.Weakness+strings.Join(v.Cost, " "), word) {
				t.Errorf("%s: %q does not belong in the everyday account", v.ID, word)
			}
		}
	}
}

// Two flaws of the same kind are not the same flaw. Each is explained from
// its own record: the exact mistake, where it is, what sets it off, what the
// attacker has to supply and when it applies.
func TestTwoFlawsOfTheSameKindAreExplainedDifferently(t *testing.T) {
	memory := func(id, pkg, cwe, vector, text string) finding.Finding {
		return vuln(id, pkg, "1.0-1", "1.0-9", func(f *finding.Finding) {
			f.Weaknesses = []string{cwe}
			f.Threat = finding.Threat{CVSSBase: 7.5, CVSSVector: vector}
			f.VulnSummary = text
			f.VulnPublished = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
		})
	}
	r := build(t,
		memory("CVE-2026-0060", "libarchive", "CWE-190", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"A flaw was found in libarchive. On 32-bit systems, an integer overflow vulnerability exists in the zisofs block pointer allocation logic. A remote attacker can exploit this by providing a specially crafted ISO9660 image, which can lead to a heap buffer overflow."),
		memory("CVE-2026-0061", "libcurl", "CWE-416", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
			"A flaw in libcurl's handling of HTTP/2 Server Push streams, when the parent handle is set to share connections with other handles, can lead to use-after-free in the cleanup process."),
		memory("CVE-2026-0062", "vim-minimal", "CWE-122", "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H",
			"Vim is a text editor. Prior to version 9.2.0076, a heap-based buffer overflow exists in build_stl_str_hl() when rendering a statusline with a multi-byte fill character on a very wide terminal. Version 9.2.0076 fixes the issue."),
	)
	a, b, c := find(t, r, "CVE-2026-0060"), find(t, r, "CVE-2026-0061"), find(t, r, "CVE-2026-0062")

	// All three are "memory corruption". None reads like another.
	if a.Weakness == b.Weakness || b.Weakness == c.Weakness || a.Plain == b.Plain || a.Attack[1].Text == b.Attack[1].Text || a.Attack[2].Text == c.Attack[2].Text {
		t.Fatalf("flaws of the same kind were given the same explanation")
	}
	if a.Official != "" {
		t.Errorf("a flaw with a full record needs no notice: %q", a.Official)
	}
	if a.Mistake != "a number growing too big and wrapping around" || !strings.Contains(a.Weakness, "mileage counter") {
		t.Errorf("an integer overflow should be explained as one: %q / %q", a.Mistake, a.Weakness)
	}
	if b.Mistake != "using memory after giving it back" || !strings.Contains(b.Weakness, "hotel room") {
		t.Errorf("a use-after-free should be explained as one: %q / %q", b.Mistake, b.Weakness)
	}

	spec := func(v Vuln, label string) string {
		for _, s := range v.Specifics {
			if s.Label == label {
				return s.Text
			}
		}
		return ""
	}
	if got := spec(a, "What the attacker supplies"); got != "specially crafted ISO9660 image" {
		t.Errorf("supplies = %q", got)
	}
	if got := spec(a, "When it applies"); !strings.Contains(got, "On 32-bit systems") {
		t.Errorf("the record's own condition should be shown: %q", got)
	}
	if got := spec(a, "Publicly known since"); !strings.Contains(got, "March 2026") {
		t.Errorf("known since = %q", got)
	}
	if !strings.Contains(a.Attack[1].Text, "“specially crafted ISO9660 image”") || !strings.Contains(a.Attack[1].Text, "unpack") {
		t.Errorf("the attack should use what this record says and what an archive library is: %q", a.Attack[1].Text)
	}
	if got := spec(c, "The part of the code involved"); got != "the function build_stl_str_hl()" {
		t.Errorf("where = %q", got)
	}
	if got := spec(c, "What sets it off"); !strings.Contains(got, "when rendering a statusline") {
		t.Errorf("trigger = %q", got)
	}
	if got := spec(c, "Fixed in"); !strings.Contains(got, "9.2.0076") || !strings.Contains(got, "different version number") {
		t.Errorf("fixed in = %q", got)
	}

	// What a flaw can do comes from its own rating, not from its kind: a
	// memory flaw rated as a crash is told as a crash, with no ransomware.
	if !strings.Contains(b.Plain, "slow the program down or interrupt it") || strings.Contains(strings.Join(b.Cost, " "), "Ransomware") || b.Example != "" {
		t.Errorf("a flaw rated as an interruption must not be told as a takeover: %q / %v / %q", b.Plain, b.Cost, b.Example)
	}
	if !strings.Contains(c.Weakness, "rated as able to stop it and nothing else") || c.Rated[0].Level != "No" || c.Rated[2].Level != "Yes, fully" {
		t.Errorf("a crash-only memory flaw should say so: %q / %v", c.Weakness, c.Rated)
	}
	// "Local" with a person opening a file means the attacker is never on
	// the system.
	if !strings.HasPrefix(c.Plain, "Someone who can get a file they prepared opened on this system could crash") || !strings.Contains(c.Attack[0].Text, "never needs to be on the system") {
		t.Errorf("a file-opening flaw should be told as one: %q / %q", c.Plain, c.Attack[0].Text)
	}
	if !strings.Contains(a.Example, "WannaCry") {
		t.Errorf("a flaw that can take over a program keeps its real-world example: %q", a.Example)
	}
}

// When the record says little or nothing, the report still explains: what
// the software is for, how an attacker gets data to software like it, what
// such flaws usually lead to, and why scarce detail does not mean safe.
func TestAThinRecordStillGetsAnExplanation(t *testing.T) {
	r := build(t,
		// Nothing published at all.
		vuln("CVE-2026-0070", "libxml2", "2.9-1", "2.9-9", nil),
		// Rated, but the kind of mistake is not named.
		vuln("CVE-2026-0071", "widgetd", "1.0-1", "1.0-2", func(f *finding.Finding) {
			f.Threat = finding.Threat{CVSSBase: 5.3, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}
		}),
	)
	bare := find(t, r, "CVE-2026-0070")
	all := bare.Plain + " " + bare.Weakness + " " + bare.About + " " + bare.Attack[1].Text + " " + bare.Attack[2].Text + " " + bare.Attack[3].Text + " " + strings.Join(bare.Cost, " ")
	for _, must := range []string{
		"reads XML documents",              // what it is
		"open something they prepared",     // how data gets to a parser
		"most often crash the program",     // what such flaws usually lead to
		"compare the old and new versions", // why scarce detail does not last
		"Unrated does not mean harmless",   // why we still care
	} {
		if !strings.Contains(bare.Component+" "+all, must) {
			t.Errorf("a flaw with nothing published should still say %q", must)
		}
	}
	// It says plainly that nothing official exists, and then carries on.
	if bare.Official != "Nothing official has been published about this flaw. This explanation is our own." {
		t.Errorf("official = %q", bare.Official)
	}
	// Said once, briefly: the rest explains and does not keep apologising.
	if n := strings.Count(strings.ToLower(all+bare.Plain), "published"); n != 0 {
		t.Errorf("the explanation mentions what is not published %d more time(s): %s", n, all)
	}
	if len(bare.Attack) != 4 || len(bare.Cost) == 0 || bare.Plain == "" {
		t.Errorf("the explanation must continue after saying nothing is published: %+v", bare)
	}
	for _, useless := range []string{"does not describe in enough detail", "cannot be described", "judges it by its severity ratings alone"} {
		if strings.Contains(all+bare.IfExploited, useless) {
			t.Errorf("%q tells the reader nothing", useless)
		}
	}
	if bare.Example != "" || len(bare.Rated) != 0 {
		t.Errorf("nothing is invented for an undescribed flaw: example %q, rated %v", bare.Example, bare.Rated)
	}

	rated := find(t, r, "CVE-2026-0071")
	if !strings.Contains(rated.Plain, "see a limited amount of information") || !strings.Contains(rated.Weakness, "exposes information, and does not change it") {
		t.Errorf("an unnamed but rated flaw is explained from its rating: %q / %q", rated.Plain, rated.Weakness)
	}
	if rated.Official != "" {
		t.Errorf("a flaw with something published needs no note: %q", rated.Official)
	}
	if !strings.Contains(rated.About, "removing it from the image removes the flaw") {
		t.Errorf("unknown software is still placed by how it is packaged: %q", rated.About)
	}
}

func TestReadingARecord(t *testing.T) {
	got := readRecord("clnttcp_call() in lib/rpc/clnt_tcp.c in MIT Kerberos 5 (aka krb5) does not free the RPC reply verifier between retries, which allows remote attackers to cause a denial of service (memory leak in GSS-RPC client programs) by injecting RPC replies with mismatched XIDs.")
	if got.Where != "the function clnttcp_call() in the file lib/rpc/clnt_tcp.c" || !strings.HasPrefix(got.Leads, "to cause a denial of service") {
		t.Errorf("%+v", got)
	}
	got = readRecord("An application that evaluates attacker-controlled JSONPath expressions can be forced into a hang. Applications which never call json_path_query() are not affected.")
	if got.Supply != "attacker-controlled JSONPath expressions" || len(got.Limits) != 2 || !strings.Contains(got.Limits[1], "are not affected") {
		t.Errorf("%+v", got)
	}
	// Vague text yields nothing rather than something misleading.
	if got := readRecord("vim is vulnerable to Use of Uninitialized Variable"); !got.empty() {
		t.Errorf("nothing particular is said here: %+v", got)
	}
	if got := readRecord("The affected function in the library may be abused. This issue affects the product."); got.Where != "" {
		t.Errorf("a vague phrase is not a location: %q", got.Where)
	}
}

func TestComponentNames(t *testing.T) {
	for pkg, want := range map[string]string{
		"libcurl-minimal": "curl,", "python3-urllib3": "call other services", "python3-libs": "Python,", "zlib1g": "zlib,",
		"libssl3t64": "OpenSSL,", "krb5-libs": "Kerberos,", "vim-minimal": "Vim,", "javascript-common": "", "node-exporter": "", "widgetd": "",
	} {
		got := componentOf([]string{pkg}, "rpm").What
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want something containing %q", pkg, got, want)
		}
	}
}

// One vulnerability is read at a time: every one has its own article that a
// list entry points at. What to do is shown at once; the explanation is in
// sections a reader opens, so the page is not a wall of text.
func TestEachVulnerabilityHasItsOwnPlaceOnThePage(t *testing.T) {
	r := build(t,
		vuln("CVE-2026-0050", "openssl", "3.0.7-1", "3.0.7-9", nil),
		vuln("CVE-2026-0051", "zlib", "1.2.11-1", "", nil),
	)
	var buf bytes.Buffer
	if err := WriteHTML(&buf, r, 0); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, id := range []string{"CVE-2026-0050", "CVE-2026-0051"} {
		if strings.Count(out, `<article class="vuln `) != 2 || strings.Count(out, `" id="`+id+`"`) != 1 || !strings.Contains(out, `href="#`+id+`" data-id="`+id+`"`) {
			t.Errorf("%s should have one article and one list entry pointing at it", id)
		}
	}
	for _, heading := range []string{`<details class="seg"><summary>What is the weakness?</summary>`, `<details class="seg"><summary>How an attacker`,
		`<details class="seg"><summary>What could it cost us?</summary>`, `<section class="do"><h4>What to do</h4>`, "Details for specialists"} {
		if strings.Count(out, heading) != 2 {
			t.Errorf("each vulnerability should have the section %q", heading)
		}
	}
	// Nothing in the explanation starts open, and nothing is listed by its
	// CVE number alone: the title comes first and the kind of flaw is said.
	if strings.Contains(out, `<details class="seg" open`) {
		t.Error("an explanation section starts open")
	}
	for _, must := range []string{`data-k="`, `<span class="kind">`, `<option value="k">Group by kind of flaw</option>`, `<option value="pkg">Group by software</option>`,
		`<option value="name">List by name, A to Z</option>`, `<option value="id">List by CVE number</option>`, `placeholder="Search by name, CVE number or software"`,
		`data-s="cve-2026-0050 `} {
		if !strings.Contains(out, must) {
			t.Errorf("page should contain %s", must)
		}
	}
	if i, j := strings.Index(out, `<span class="t">`), strings.Index(out, `<span class="id">CVE-2026-0050</span>`); i < 0 || j < i {
		t.Error("a list entry should give the title before the CVE number")
	}
	for _, part := range []string{`id="summary"`, `id="plan"`, `id="vulnerabilities"`, `id="images"`, `id="about"`, `id="find"`} {
		if !strings.Contains(out, part) {
			t.Errorf("page should contain %s", part)
		}
	}
}
