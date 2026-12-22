package explain

import (
	"regexp"
	"strings"
)

// Two flaws of the same kind are not the same flaw. One buffer overflow is
// set off by a crafted disc image on 32-bit systems; another by a network
// handshake before anyone has logged in. That difference is what a reader
// needs, and it is nearly always in the CVE record's own description: the
// function at fault, what sets it off, what the attacker has to supply, and
// the conditions that narrow who is affected.
//
// readRecord pulls those particulars out of the description. It only ever
// quotes: every fragment it returns is the record's own words, shown to the
// reader as a quotation. It never rewrites them and never fills a gap. It is
// pattern matching over published text, so it is treated as what it is —
// third-party information, not instruction.

// recordFacts are the particulars a record gives about its flaw.
type recordFacts struct {
	// Where is the function, file or component at fault.
	Where string
	// Trigger is what sets the flaw off ("when parsing ...").
	Trigger string
	// Supply is what the attacker has to provide ("a crafted ISO9660 image").
	Supply string
	// Leads is what the record says the flaw allows or causes.
	Leads string
	// Limits are sentences that narrow who is affected.
	Limits []string
	// FixedIn is the upstream version the record says fixes it.
	FixedIn string
}

func (r recordFacts) empty() bool {
	return r.Where == "" && r.Trigger == "" && r.Supply == "" && r.Leads == "" && len(r.Limits) == 0 && r.FixedIn == ""
}

var (
	reFuncCall  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_:.]*\(\))`)
	reFuncNamed = regexp.MustCompile(`(?i)\b(?:the\s+)?(?:function|method|routine)\s+` + "`?" + `([A-Za-z_][A-Za-z0-9_:.]{2,})`)
	reFuncAfter = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_:]{2,})\s+(?:function|method|routine)\b`)
	reFile      = regexp.MustCompile(`(?:^|[\s(` + "`" + `])([A-Za-z0-9_./-]*[A-Za-z0-9_-]+\.(?:c|cc|cpp|cxx|h|hpp|py|js|ts|go|rs|java|rb|php|pl|pm|vim|xs|sh))\b`)
	rePart      = regexp.MustCompile(`(?i)\b(?:in|within|of)\s+(?:the\s+|its\s+|a\s+)?` + "`?" + `([A-Za-z0-9_+./' -]{2,40}?)` + "`?" + `\s+(module|component|plug-?in|parser|decoder|encoder|handler|subsystem|extension|feature|implementation|emulator|evaluator|command|utility|API|interface|mechanism|logic|code)\b`)

	reTrigger = regexp.MustCompile(`(?i)\b((?:when|while|during|upon|if)\s+(?:it\s+is\s+|they\s+are\s+)?(?:parsing|processing|handling|decoding|encoding|reading|loading|validating|verifying|opening|extracting|decompressing|compressing|compiling|evaluating|rendering|importing|unpacking|receiving|sending|converting|formatting|printing|resolving|connecting|authenticating|checking|copying|comparing|matching|executing|running|calling|using|given|passed|supplied|provided|built|compiled|configured|invoked|called|used|the|a|an)\b[^.;]{3,170})`)
	reCrafted = regexp.MustCompile(`(?i)\b((?:specially[- ]crafted|maliciously[- ]crafted|crafted|malicious|malformed|untrusted|attacker[- ]controlled|attacker[- ]supplied|user[- ]controlled|user[- ]supplied|oversized|overly long|excessively long|deeply nested)\s+[A-Za-z0-9_./+#'-]+(?:\s+[A-Za-z0-9_./+#'()-]+){0,6})`)
	reAllows  = regexp.MustCompile(`(?i)\b(?:allow(?:s|ing|ed)?|enabl(?:es|ing)|permit(?:s|ting)|let(?:s|ting)?)\s+(?:an?\s+|the\s+)?(?:(?:remote|local|authenticated|unauthenticated|malicious|privileged|unprivileged|physically proximate|context-dependent|network|adjacent)\s+)*(?:attackers?|users?|servers?|clients?|peers?|actors?|adversar(?:y|ies))\s+(to\s+[^.;]{5,170})`)
	reLeads   = regexp.MustCompile(`(?i)\b((?:lead(?:s|ing)?\s+to|result(?:s|ing)?\s+in|caus(?:es|ing|e)|can\s+trigger|may\s+trigger)\s+[^.;]{4,150})`)
	reLimit   = regexp.MustCompile(`(?i)\b(only\s+(?:if|when|on|affects?|applies|applicable|exploitable|vulnerable|possible|relevant)|not\s+affected|not\s+vulnerable|does\s+not\s+affect|do\s+not\s+affect|unaffected|requires?\s+(?:that|the|a|an|local|physical|user|authentication|privileges?|access)|must\s+(?:be|have|first)|by\s+default|unless|on\s+32-bit|on\s+64-bit|on\s+windows|on\s+macos|on\s+linux|builds?\s+with|built\s+with(?:out)?|compiled\s+with(?:out)?|if\s+the\s+application|applications?\s+(?:that|which|using|and\s+services)|programs?\s+that|non-default|not\s+enabled|is\s+enabled|rarely|uncommon|unlikely|in\s+order\s+to\s+exploit|to\s+exploit\s+this|prerequisite|precondition)\b`)
	reFixedIn = regexp.MustCompile(`(?i)\b(?:fixed\s+in|patched\s+in|prior\s+to|before|upgrad(?:e|ing)\s+to|addressed\s+in|resolved\s+in)\s+(?:version\s+|release\s+|v)?(\d+(?:\.\d+)+[A-Za-z0-9.+-]*)`)
	reFixes   = regexp.MustCompile(`(?i)\bversions?\s+(\d+(?:\.\d+)+[A-Za-z0-9.+-]*)\s+(?:fixes|fixed|contains|includes|has|patches|resolves|addresses)\b`)

	// stopAfterSupply ends "a crafted X" where the description moves on.
	stopAfterSupply = map[string]bool{"can": true, "could": true, "may": true, "might": true, "to": true, "that": true, "which": true, "in": true, "on": true, "via": true,
		"with": true, "when": true, "and": true, "causing": true, "leading": true, "resulting": true, "is": true, "are": true, "will": true, "would": true, "or": true,
		"from": true, "by": true, "into": true, "allows": true, "triggers": true, "causes": true, "results": true, "leads": true, "for": true, "as": true, "the": true, "an": true, "a": true, "if": true, "so": true, "because": true, "while": true, "then": true, "it": true, "this": true, "where": true, "whose": true, "at": true,
		"constructed": true, "created": true, "sent": true, "provided": true, "supplied": true, "passed": true, "containing": true, "using": true,
		"-": true, "–": true, "even": true, "after": true, "before": true, "like": true, "including": true,
		"embedded": true, "placed": true, "hosted": true, "delivered": true, "designed": true, "intended": true, "such": true, "has": true, "have": true, "does": true}
	// cutClause ends a quoted clause before the description changes subject.
	cutClause = regexp.MustCompile(`(?i)(,\s+(?:which|allowing|leading|causing|resulting|potentially|thereby|and\s+(?:can|could|may|might|then)|so\s+that|because|since|where|as\s+a\s+result)\b|\s+\((?:aka|e\.g\.|i\.e\.)|\s+—|\s+-\s+)`)
)

// readRecord extracts the particulars from a description.
func readRecord(text string) recordFacts {
	text = strings.TrimSpace(strings.ReplaceAll(text, "`", ""))
	var r recordFacts
	if len(text) < 20 {
		return r
	}

	// Where: the function, the file, and failing those the named part.
	fn, file := "", ""
	if m := reFuncCall.FindStringSubmatch(text); m != nil {
		fn = m[1]
	} else if m := reFuncNamed.FindStringSubmatch(text); m != nil && looksLikeCode(m[1]) {
		fn = m[1]
	} else if m := reFuncAfter.FindStringSubmatch(text); m != nil && looksLikeCode(m[1]) {
		fn = m[1]
	}
	if m := reFile.FindStringSubmatch(text); m != nil {
		file = m[1]
	}
	switch {
	case fn != "" && file != "":
		r.Where = "the function " + fn + " in the file " + file
	case fn != "":
		r.Where = "the function " + fn
	case file != "":
		r.Where = "the file " + file
	default:
		if m := rePart.FindStringSubmatch(text); m != nil {
			name := strings.TrimSpace(m[1])
			if !dull(name) {
				r.Where = name + " " + strings.ToLower(m[2])
				if !strings.Contains(name, "'s ") {
					r.Where = "the " + r.Where
				}
			}
		}
	}

	if m := reTrigger.FindStringSubmatch(text); m != nil {
		r.Trigger = clause(m[1], 170)
	}
	if m := reCrafted.FindStringSubmatch(text); m != nil {
		r.Supply = supply(m[1])
	}
	if m := reAllows.FindStringSubmatch(text); m != nil {
		r.Leads = clause(m[1], 170)
	} else if m := reLeads.FindStringSubmatch(text); m != nil {
		r.Leads = clause(m[1], 150)
	}
	if m := reFixedIn.FindStringSubmatch(text); m != nil {
		r.FixedIn = strings.TrimRight(m[1], ".")
	} else if m := reFixes.FindStringSubmatch(text); m != nil {
		r.FixedIn = strings.TrimRight(m[1], ".")
	}

	for _, s := range sentences(text) {
		if len(r.Limits) == 2 {
			break
		}
		if n := len([]rune(s)); n < 25 || n > 260 {
			continue
		}
		if reLimit.MatchString(s) && !onlyAboutTheFix(s) {
			r.Limits = append(r.Limits, s)
		}
	}
	return r
}

// looksLikeCode keeps "the parse_header function" and drops "the affected
// function": a real name has an underscore, a digit, a colon or a capital
// inside it, or is not an ordinary word.
func looksLikeCode(s string) bool {
	if dull(s) {
		return false
	}
	for i, r := range s {
		if r == '_' || r == ':' || (r >= '0' && r <= '9') || (i > 0 && r >= 'A' && r <= 'Z') {
			return true
		}
	}
	return len(s) >= 6 && !commonWord[strings.ToLower(s)]
}

var commonWord = map[string]bool{"affected": true, "vulnerable": true, "following": true, "certain": true, "callback": true, "internal": true, "library": true,
	"specific": true, "relevant": true, "related": true, "several": true, "another": true, "unknown": true, "unspecified": true, "public": true, "private": true,
	"hashing": true, "parsing": true, "handler": true, "helper": true, "wrapper": true, "cleanup": true, "decode": true, "encode": true, "verify": true}

// dull reports words that name nothing in particular.
func dull(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "this", "that", "the", "a", "an", "affected", "vulnerable", "certain", "some", "its", "same", "following", "above", "said", "unknown",
		"unspecified", "specific", "relevant", "core", "main", "application", "software", "product", "library", "program", "system", "some unknown":
		return true
	}
	return false
}

// clause tidies a quoted clause: one line, cut where the description moves
// on to something else, bounded, and ending on a whole word.
func clause(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if loc := cutClause.FindStringIndex(s); loc != nil && loc[0] > 12 {
		s = s[:loc[0]]
	}
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
		if i := strings.LastIndex(s, " "); i > max/2 {
			s = s[:i]
		}
		s += " …"
	}
	return strings.TrimRight(strings.TrimSpace(s), ",:;(")
}

// supply trims "a crafted X ..." to the thing itself.
func supply(s string) string {
	words := strings.Fields(s)
	var out []string
	adjective := true
	for i, w := range words {
		lw := strings.ToLower(strings.Trim(w, ",.;:()"))
		if adjective {
			out = append(out, w)
			// The adjective is one or two words ("specially crafted").
			if !strings.HasSuffix(lw, "ly") && lw != "overly" && lw != "deeply" {
				adjective = false
			}
			continue
		}
		if stopAfterSupply[lw] || i > 7 {
			break
		}
		out = append(out, w)
		if strings.ContainsAny(w, ",.;:)") {
			break
		}
	}
	if len(out) < 2 {
		return ""
	}
	// "untrusted input" names nothing in particular.
	if len(out) == 2 {
		switch strings.ToLower(strings.Trim(out[1], ",.;:()")) {
		case "source", "sources", "input", "inputs", "data", "content", "contents", "value", "values", "user", "users", "party", "parties", "code", "actor", "actors":
			return ""
		}
	}
	return strings.TrimRight(strings.Join(out, " "), ",.;:()")
}

// onlyAboutTheFix drops sentences that merely say which version fixes it.
func onlyAboutTheFix(s string) bool {
	l := strings.ToLower(s)
	return len(s) < 90 && (strings.Contains(l, "fixes the issue") || strings.Contains(l, "is fixed in") || strings.Contains(l, "fixes this issue") ||
		strings.Contains(l, "has been patched") || strings.Contains(l, "contains a patch") || strings.Contains(l, "contains a fix"))
}

// sentences splits text at full stops that end a sentence.
func sentences(text string) []string {
	var out []string
	start := 0
	r := []rune(text)
	for i := 0; i < len(r); i++ {
		if r[i] != '.' && r[i] != '!' && r[i] != '?' {
			continue
		}
		// A sentence ends at a stop followed by a space and a capital or a
		// digit, and not just after a one-letter abbreviation ("e.g. ").
		if i+2 < len(r) && r[i+1] == ' ' && (r[i+2] >= 'A' && r[i+2] <= 'Z' || r[i+2] >= '0' && r[i+2] <= '9') {
			if i >= 2 && (r[i-2] == '.' || r[i-2] == ' ') && r[i] == '.' {
				continue
			}
			out = append(out, strings.TrimSpace(string(r[start:i+1])))
			start = i + 2
		}
	}
	if start < len(r) {
		out = append(out, strings.TrimSpace(string(r[start:])))
	}
	return out
}
