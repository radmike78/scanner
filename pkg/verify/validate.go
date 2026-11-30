package verify

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
)

// Everything rendered into a Containerfile is validated here first.
//
// Most of it comes from the image under test: package names and versions are
// read out of the image's own package database, and the user it runs as is
// read out of its config. An image is untrusted input — a scanner that builds
// on top of whatever an image says about itself will run whatever that image
// wants. A package named "util-linux; curl … | sh" or a user field carrying a
// newline followed by "RUN …" would otherwise become a build step executed as
// root with network access.
//
// The rule is an allowlist per ecosystem, matched against each format's own
// published grammar, not a blocklist of dangerous characters: a blocklist is
// a guess about what the shell will do, and the shell always knows more.
// Values are also shell-quoted when rendered, so that a later loosening of a
// pattern here cannot reopen the hole on its own.

// maxField bounds every value. Real package names and versions are far
// shorter; anything longer is not a package.
const maxField = 214 // npm's own limit, the longest of the ecosystems here

var (
	// Debian policy §5.6.1: lowercase letters, digits, plus, minus, period;
	// at least two characters, starting alphanumeric.
	debName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	// Debian policy §5.6.12: [epoch:]upstream[-revision].
	debVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:-]*$`)

	// apk: names are alphanumerics with . _ + -; versions like 1.36.1-r15.
	apkName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	apkVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)

	// rpm: names allow . _ + -; [epoch:]version-release also uses ~ and ^
	// for pre- and post-release ordering.
	rpmName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	rpmVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~^:-]*$`)

	// PEP 508 names; PEP 440 versions, including the ! epoch separator.
	pipName    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	pipVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.!+_-]*$`)

	// npm, including scoped packages (@scope/name); semver versions. New
	// names are lowercase, but older packages such as JSONStream are not, and
	// they are still in lockfiles.
	npmName    = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)
	npmVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*$`)

	// RubyGems.
	gemName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	gemVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`) // platform gems: 1.16.0-x86_64-linux

	// The user an image runs as: a name or numeric ID, optionally with a
	// group. This is what Containerfile USER accepts, minus anything else.
	imageUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(:[A-Za-z0-9_][A-Za-z0-9_.-]*)?$`)

	// Finding IDs: CVE-2024-28085, GHSA-xxxx-xxxx-xxxx, DSA-6113-1,
	// DEBIAN-CVE-…, ALSA-2024:1234, RHSA-2026:4012.
	findingID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)
)

func grammar(m Manager) (nameRE, versionRE *regexp.Regexp, ok bool) {
	switch m {
	case ManagerAPT:
		return debName, debVersion, true
	case ManagerAPK:
		return apkName, apkVersion, true
	case ManagerDNF, ManagerYUM, ManagerMicroDNF:
		return rpmName, rpmVersion, true
	case ManagerPip:
		return pipName, pipVersion, true
	case ManagerNPM:
		return npmName, npmVersion, true
	case ManagerGem:
		return gemName, gemVersion, true
	}
	return nil, nil, false
}

// ValidatePackage reports whether a package name and version are well formed
// for the given package manager. Anything that is not is refused rather than
// cleaned up: a package name that needs cleaning is not a package name.
func ValidatePackage(m Manager, pkg, version string) error {
	nameRE, versionRE, ok := grammar(m)
	if !ok {
		return fmt.Errorf("unsupported package manager %q", m)
	}
	if err := check("package name", pkg, nameRE); err != nil {
		return fmt.Errorf("%s package: %w", m, err)
	}
	if err := check("version", version, versionRE); err != nil {
		return fmt.Errorf("%s package %s: %w", m, pkg, err)
	}
	return nil
}

// ValidateImageRef reports whether ref is a well-formed image reference, and
// nothing more than one.
func ValidateImageRef(ref string) error {
	if ref == "" {
		return fmt.Errorf("image reference is empty")
	}
	if len(ref) > 512 || strings.ContainsAny(ref, " \t\r\n\\'\"`$;|&<>(){}") {
		return fmt.Errorf("image reference %s is not a plain image reference", quoteForError(ref))
	}
	if _, err := name.ParseReference(ref); err != nil {
		return fmt.Errorf("image reference %s: %w", quoteForError(ref), err)
	}
	return nil
}

// ValidateUser reports whether u is a plain user or user:group.
func ValidateUser(u string) error {
	return check("image user", u, imageUser)
}

// ValidateFindingID reports whether id looks like an advisory identifier.
func ValidateFindingID(id string) error {
	return check("finding ID", id, findingID)
}

func check(what, v string, re *regexp.Regexp) error {
	if v == "" {
		return fmt.Errorf("%s is empty", what)
	}
	if len(v) > maxField {
		return fmt.Errorf("%s is %d characters, longer than any real one", what, len(v))
	}
	if !re.MatchString(v) {
		return fmt.Errorf("%s %s contains characters its format does not allow; "+
			"it came from the image under test and is refused rather than built", what, quoteForError(v))
	}
	return nil
}

// quoteForError renders an untrusted value safely inside an error message:
// quoted, control characters escaped, and truncated, so a hostile value
// cannot forge extra lines in a terminal or a log.
func quoteForError(v string) string {
	if len(v) > 80 {
		v = v[:80] + "…"
	}
	return fmt.Sprintf("%q", v)
}

// shellQuote wraps a value in single quotes for /bin/sh. Validation above is
// the gate; this is the backstop, so that even a value that should never have
// passed still reaches the package manager as one literal argument.
func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
