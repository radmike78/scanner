// Package match turns an inventory into findings.
//
// The interesting part is not the lookup, it is the version comparison. Every
// ecosystem orders versions differently, and getting it wrong in either
// direction is expensive: too loose and the tool reports vulnerabilities that
// were fixed two releases ago, too strict and it misses live ones. Debian and
// Alpine have well-specified orderings, and they are implemented here rather
// than approximated.
package match

import (
	"strconv"
	"strings"
	"unicode"
)

// Compare returns -1, 0 or 1 for a vs b, using the ordering of the given
// package type.
func Compare(pkgType, a, b string) int {
	switch pkgType {
	case "deb":
		return compareDpkg(a, b)
	case "apk":
		return compareApk(a, b)
	case "rpm":
		return compareRPM(a, b)
	case "java", "maven":
		return compareMaven(a, b)
	case "python", "pypi":
		return comparePEP440(a, b)
	default:
		return compareGeneric(a, b)
	}
}

// compareDpkg implements the Debian version ordering: optional epoch, upstream
// version, optional revision. Within each part, digits compare numerically and
// non-digits compare by a modified ASCII order in which "~" sorts before
// everything, including the empty string — which is what makes 1.0~rc1 older
// than 1.0.
func compareDpkg(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	if c := cmpInt(ea, eb); c != 0 {
		return c
	}
	if c := compareDebPart(ua, ub); c != 0 {
		return c
	}
	return compareDebPart(ra, rb)
}

func splitDeb(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i >= 0 {
		epoch, _ = strconv.Atoi(v[:i])
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, "-"); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// compareDebPart walks two version strings alternating non-digit and digit
// runs, per Debian policy 5.6.12.
func compareDebPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		// Non-digit run.
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ca, cb := debOrder(byteAt(a, i)), debOrder(byteAt(b, j))
			if ca != cb {
				return sign(ca - cb)
			}
			if i < len(a) && !isDigit(a[i]) {
				i++
			}
			if j < len(b) && !isDigit(b[j]) {
				j++
			}
		}
		// Digit run: leading zeros are insignificant.
		si, sj := i, j
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		na := strings.TrimLeft(a[si:i], "0")
		nb := strings.TrimLeft(b[sj:j], "0")
		if len(na) != len(nb) {
			return sign(len(na) - len(nb))
		}
		if c := strings.Compare(na, nb); c != 0 {
			return c
		}
	}
	return 0
}

// debOrder gives "~" a value below the end of string, letters below
// punctuation, per Debian's ordering rules.
func debOrder(c byte) int {
	switch {
	case c == 0:
		return 0
	case c == '~':
		return -1
	case isAlpha(c):
		return int(c)
	default:
		return int(c) + 256
	}
}

// compareApk implements Alpine's apk version ordering: dot-separated numbers,
// an optional single letter, optional _suffix parts where pre-release suffixes
// sort before the release, and an -rN package revision.
func compareApk(a, b string) int {
	na, sa, pa, ra := splitApk(a)
	nb, sb, pb, rb := splitApk(b)

	for i := 0; i < len(na) || i < len(nb); i++ {
		x, y := 0, 0
		if i < len(na) {
			x, _ = strconv.Atoi(na[i])
		}
		if i < len(nb) {
			y, _ = strconv.Atoi(nb[i])
		}
		if c := cmpInt(x, y); c != 0 {
			return c
		}
	}
	if c := strings.Compare(sa, sb); c != 0 {
		return c
	}
	if c := compareApkSuffix(pa, pb); c != 0 {
		return c
	}
	return cmpInt(ra, rb)
}

func splitApk(v string) (nums []string, letter string, suffix string, rev int) {
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		if n, err := strconv.Atoi(v[i+2:]); err == nil {
			rev = n
			v = v[:i]
		}
	}
	if i := strings.Index(v, "_"); i >= 0 {
		suffix = v[i+1:]
		v = v[:i]
	}
	if len(v) > 0 && isAlpha(v[len(v)-1]) {
		letter = string(v[len(v)-1])
		v = v[:len(v)-1]
	}
	return strings.Split(v, "."), letter, suffix, rev
}

// apkSuffixRank orders Alpine's suffixes. Anything before the release sorts
// negative, anything after sorts positive, so 1.0_alpha1 < 1.0 < 1.0_p1.
func apkSuffixRank(s string) (int, int) {
	name := strings.TrimRightFunc(s, unicode.IsDigit)
	num := 0
	if len(name) < len(s) {
		num, _ = strconv.Atoi(s[len(name):])
	}
	switch name {
	case "alpha":
		return -4, num
	case "beta":
		return -3, num
	case "pre":
		return -2, num
	case "rc":
		return -1, num
	case "":
		return 0, 0
	case "cvs", "svn", "git", "hg", "p":
		return 1, num
	default:
		return 0, num
	}
}

func compareApkSuffix(a, b string) int {
	ra, na := apkSuffixRank(a)
	rb, nb := apkSuffixRank(b)
	if c := cmpInt(ra, rb); c != 0 {
		return c
	}
	return cmpInt(na, nb)
}

// compareGeneric is a numeric-aware comparison for ecosystems without a
// specified ordering here (npm, PyPI, Maven). It handles the common shapes —
// dotted numbers with an optional pre-release tail — and treats a version with
// a pre-release suffix as older than the same version without one. It is not a
// full semver or PEP 440 implementation, and exotic versions will be compared
// approximately rather than correctly.
func compareGeneric(a, b string) int {
	ca, pa := splitPre(a)
	cb, pb := splitPre(b)

	fa, fb := strings.Split(ca, "."), strings.Split(cb, ".")
	for i := 0; i < len(fa) || i < len(fb); i++ {
		x, y := fieldAt(fa, i), fieldAt(fb, i)
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		if ex == nil && ey == nil {
			if c := cmpInt(nx, ny); c != 0 {
				return c
			}
			continue
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	switch {
	case pa == "" && pb == "":
		return 0
	case pa == "":
		return 1 // a release outranks its own pre-releases
	case pb == "":
		return -1
	default:
		return strings.Compare(pa, pb)
	}
}

func splitPre(v string) (core, pre string) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	for i := 0; i < len(v); i++ {
		if v[i] == '-' || v[i] == '+' {
			return v[:i], v[i+1:]
		}
	}
	// Forms like 1.0.0rc1 or 2.0b3.
	for i := 1; i < len(v); i++ {
		if isAlpha(v[i]) && v[i-1] != '.' && isDigit(v[i-1]) {
			return v[:i], v[i:]
		}
	}
	return v, ""
}

func fieldAt(f []string, i int) string {
	if i < len(f) {
		return f[i]
	}
	return "0"
}

func byteAt(s string, i int) byte {
	if i < len(s) {
		return s[i]
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func cmpInt(a, b int) int { return sign(a - b) }

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
