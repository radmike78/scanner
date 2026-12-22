package match

import (
	"strconv"
	"strings"
)

// Maven and Python each define how their version numbers are ordered, and
// both differ from "split on dots and compare" in ways that matter at
// exactly the version where a fix lands: guava 32.0.0-jre is a release, not
// a pre-release of 32.0.0, and torch 2.1.0+cu118 is 2.1.0 built for one
// GPU, not something older than it.

// compareMaven orders two Maven versions the way Maven does for the forms
// libraries actually use: numbers compare as numbers, a known qualifier
// (alpha, beta, milestone, rc, snapshot) is older than the release, "ga",
// "final" and "release" are the release, "sp" and any other word is newer,
// and trailing zeros do not count. Maven's rules for mixing "." and "-" in
// unusual ways are not reproduced.
func compareMaven(a, b string) int {
	x, y := mavenItems(a), mavenItems(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q mavenItem
		if i < len(x) {
			p = x[i]
		} else {
			p = mavenItem{null: true}
		}
		if i < len(y) {
			q = y[i]
		} else {
			q = mavenItem{null: true}
		}
		if c := p.compare(q); c != 0 {
			return c
		}
	}
	return 0
}

type mavenItem struct {
	null  bool
	isNum bool
	num   string // digits without leading zeros
	word  string
}

// qualifierRank places a word relative to the plain release, which is 6.
func qualifierRank(w string) int {
	switch w {
	case "alpha":
		return 1
	case "beta":
		return 2
	case "milestone":
		return 3
	case "rc", "cr":
		return 4
	case "snapshot":
		return 5
	case "", "ga", "final", "release":
		return 6
	case "sp":
		return 7
	}
	return 8
}

func (p mavenItem) compare(q mavenItem) int {
	switch {
	case p.null && q.null:
		return 0
	case p.null:
		return -q.compare(p)
	case q.null:
		if p.isNum {
			if p.num == "0" {
				return 0
			}
			return 1
		}
		return cmpInt(qualifierRank(p.word), 6)
	case p.isNum && q.isNum:
		if len(p.num) != len(q.num) {
			return cmpInt(len(p.num), len(q.num))
		}
		return strings.Compare(p.num, q.num)
	case p.isNum:
		return 1 // a number is newer than any word in the same place
	case q.isNum:
		return -1
	}
	rp, rq := qualifierRank(p.word), qualifierRank(q.word)
	if rp != rq {
		return cmpInt(rp, rq)
	}
	if rp == 8 {
		return strings.Compare(p.word, q.word)
	}
	return 0
}

func mavenItems(v string) []mavenItem {
	v = strings.ToLower(strings.TrimSpace(v))
	var out []mavenItem
	flush := func(tok string, digits bool, nextDigit bool) {
		if tok == "" {
			return
		}
		if digits {
			tok = strings.TrimLeft(tok, "0")
			if tok == "" {
				tok = "0"
			}
			out = append(out, mavenItem{isNum: true, num: tok})
			return
		}
		// "a", "b" and "m" directly before a number are alpha, beta and
		// milestone: 1.0a1, 2.0m3.
		if nextDigit {
			switch tok {
			case "a":
				tok = "alpha"
			case "b":
				tok = "beta"
			case "m":
				tok = "milestone"
			}
		}
		out = append(out, mavenItem{word: tok})
	}
	start := 0
	for i := 0; i <= len(v); i++ {
		if i < len(v) && v[i] != '.' && v[i] != '-' && v[i] != '_' && (i == start || isDigit(v[i]) == isDigit(v[i-1])) {
			continue
		}
		tok := v[start:i]
		flush(tok, tok != "" && isDigit(tok[0]), i < len(v) && isDigit(v[i]))
		if i < len(v) && (v[i] == '.' || v[i] == '-' || v[i] == '_') {
			start = i + 1
		} else {
			start = i
		}
	}
	// Trailing zeros and release words do not make a version newer.
	for len(out) > 0 {
		last := out[len(out)-1]
		if (last.isNum && last.num == "0") || (!last.isNum && qualifierRank(last.word) == 6) {
			out = out[:len(out)-1]
			continue
		}
		break
	}
	return out
}

// comparePEP440 orders two Python versions by PEP 440: an optional epoch,
// the release numbers, then pre-release (a, b, rc), post-release and
// development markers. The local part after "+" names a build variant and
// does not make a version older or newer for this purpose.
func comparePEP440(a, b string) int {
	x, okx := parsePEP440(a)
	y, oky := parsePEP440(b)
	if !okx || !oky {
		return compareGeneric(a, b)
	}
	if c := cmpInt(x.epoch, y.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(x.release) || i < len(y.release); i++ {
		var p, q int
		if i < len(x.release) {
			p = x.release[i]
		}
		if i < len(y.release) {
			q = y.release[i]
		}
		if c := cmpInt(p, q); c != 0 {
			return c
		}
	}
	for i := range x.key {
		if c := cmpInt(x.key[i], y.key[i]); c != 0 {
			return c
		}
	}
	return 0
}

type pep440 struct {
	epoch   int
	release []int
	// key orders what follows the release: pre kind, pre number, post,
	// dev. A missing part is given the value that sorts it correctly.
	key [4]int
}

func parsePEP440(v string) (pep440, bool) {
	var out pep440
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.Index(v, "+"); i >= 0 {
		v = v[:i]
	}
	if e, rest, ok := strings.Cut(v, "!"); ok {
		n, err := strconv.Atoi(e)
		if err != nil {
			return out, false
		}
		out.epoch, v = n, rest
	}
	i := 0
	for i < len(v) {
		j := i
		for j < len(v) && isDigit(v[j]) {
			j++
		}
		if j == i {
			break
		}
		n, err := strconv.Atoi(v[i:j])
		if err != nil {
			return out, false
		}
		out.release = append(out.release, n)
		i = j
		if i < len(v) && v[i] == '.' && i+1 < len(v) && isDigit(v[i+1]) {
			i++
			continue
		}
		break
	}
	if len(out.release) == 0 {
		return out, false
	}
	const none = 1 << 30
	preKind, preNum, post, dev := none, 0, -1, none
	rest := v[i:]
	take := func(words ...string) (int, bool) {
		trimmed := strings.TrimLeft(rest, ".-_")
		for _, w := range words {
			if strings.HasPrefix(trimmed, w) {
				rest = strings.TrimLeft(trimmed[len(w):], ".-_")
				j := 0
				for j < len(rest) && isDigit(rest[j]) {
					j++
				}
				n, _ := strconv.Atoi(rest[:j])
				rest = rest[j:]
				return n, true
			}
		}
		return 0, false
	}
	if n, ok := take("alpha", "a"); ok {
		preKind, preNum = 0, n
	} else if n, ok := take("beta", "b"); ok {
		preKind, preNum = 1, n
	} else if n, ok := take("rc", "c", "preview", "pre"); ok {
		preKind, preNum = 2, n
	}
	if n, ok := take("post", "rev", "r"); ok {
		post = n
	} else if len(rest) > 1 && rest[0] == '-' && isDigit(rest[1]) {
		// "1.0-1" is the short way to write the post-release 1.0.post1.
		j := 1
		for j < len(rest) && isDigit(rest[j]) {
			j++
		}
		post, _ = strconv.Atoi(rest[1:j])
		rest = rest[j:]
	}
	if n, ok := take("dev"); ok {
		dev = n
	}
	if strings.TrimLeft(rest, ".-_") != "" {
		return out, false
	}
	// 1.0.dev1 comes before 1.0a1: a development release of the final
	// version, with nothing else, sorts before any pre-release.
	if preKind == none && post == -1 && dev != none {
		preKind = -1
	}
	out.key = [4]int{preKind, preNum, post, dev}
	return out, true
}

// pypiName is a Python project name as PyPI compares them: case does not
// matter, and runs of "-", "_" and "." are the same thing.
func pypiName(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			dash = true
			continue
		}
		if dash && b.Len() > 0 {
			b.WriteByte('-')
		}
		dash = false
		b.WriteRune(r)
	}
	return b.String()
}
