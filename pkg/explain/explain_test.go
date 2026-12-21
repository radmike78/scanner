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

// The account for a non-specialist: who could do what, the weakness in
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
			f.Threat = finding.Threat{CVSSBase: 7.8, CVSSVector: "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H"}
		}),
		vuln("CVE-2026-0042", "widgetd", "1.0-1", "1.0-2", nil), // nothing published about it
	)

	v := find(t, r, "CVE-2026-0040")
	if v.Plain != "Anyone who can reach this software over the network could take over the program, or crash it, without needing a password." {
		t.Errorf("plain = %q", v.Plain)
	}
	if !strings.Contains(v.Component, "encrypt network connections") {
		t.Errorf("a reader should be told what OpenSSL is: %q", v.Component)
	}
	if !strings.Contains(v.Weakness, "paper form") {
		t.Errorf("the weakness should be explained with something familiar: %q", v.Weakness)
	}
	if len(v.Attack) != 4 || v.Attack[0].Title != "Find a way to reach it" || v.Attack[3].Title != "Use what they gained" {
		t.Fatalf("attack steps = %+v", v.Attack)
	}
	if !strings.Contains(v.Attack[0].Text, "scanned on its own") {
		t.Errorf("with no deployment known, the report should say so: %q", v.Attack[0].Text)
	}
	if !strings.Contains(v.Attack[1].Text, "No password") || !strings.Contains(v.Attack[2].Text, "attack code for this flaw is published") {
		t.Errorf("steps should reflect what the attack needs and that code is public: %q / %q", v.Attack[1].Text, v.Attack[2].Text)
	}
	if len(v.Cost) < 3 || !strings.Contains(strings.Join(v.Cost, " "), "Ransomware") || v.Example == "" {
		t.Errorf("cost %v, example %q", v.Cost, v.Example)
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

	// With nothing published, the report says what it does not know rather
	// than inventing an attack.
	bare := find(t, r, "CVE-2026-0042")
	if !strings.Contains(bare.Weakness, "does not say what kind of mistake") || len(bare.Attack) != 4 || bare.Example != "" {
		t.Errorf("an undescribed flaw must not be given a story: %+v", bare)
	}
	for _, v := range r.Vulns {
		for _, word := range []string{"will be", "definitely", "CWE-", "CVSS"} {
			if strings.Contains(v.Plain+v.Weakness+strings.Join(v.Cost, " "), word) {
				t.Errorf("%s: %q does not belong in the everyday account", v.ID, word)
			}
		}
	}
}

func TestComponentNames(t *testing.T) {
	for pkg, want := range map[string]string{
		"libcurl-minimal": "curl,", "python3-urllib3": "call other services", "python3-libs": "Python,", "zlib1g": "zlib,",
		"libssl3t64": "OpenSSL,", "krb5-libs": "Kerberos,", "vim-minimal": "Vim,", "javascript-common": "", "node-exporter": "", "widgetd": "",
	} {
		got := componentOf([]string{pkg})
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want something containing %q", pkg, got, want)
		}
	}
}

// One vulnerability is read at a time: every one has its own article that a
// list entry points at, and the sections inside it are numbered so a reader
// always knows where they are.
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
	for _, heading := range []string{"<i>1</i>What is the weakness?", "<i>2</i>How an attacker", "<i>5</i>What could it cost us?", "<i>7</i>What should we do?", "Details for specialists"} {
		if strings.Count(out, heading) != 2 {
			t.Errorf("each vulnerability should have the section %q", heading)
		}
	}
	for _, part := range []string{`id="summary"`, `id="plan"`, `id="vulnerabilities"`, `id="images"`, `id="about"`, `id="find"`} {
		if !strings.Contains(out, part) {
			t.Errorf("page should contain %s", part)
		}
	}
}
