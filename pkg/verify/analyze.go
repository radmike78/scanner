package verify

import (
	"fmt"
	"regexp"
	"strings"
)

// Verdict is the outcome of a fix test.
type Verdict string

const (
	// VerdictPass means the candidate built, the package really changed, the
	// application came up and nothing in its output looked like an
	// incompatibility.
	VerdictPass Verdict = "pass"
	// VerdictPassWithWarnings means it worked, but something is worth reading
	// before merging: deprecation warnings, a behaviour difference against the
	// recorded baseline, a smoke test that was never provided.
	VerdictPassWithWarnings Verdict = "pass_with_warnings"
	// VerdictIncompatible means the candidate broke in a way attributable to
	// the change: a missing symbol, a removed module, a library it can no
	// longer load.
	VerdictIncompatible Verdict = "incompatible"
	// VerdictFailed means it broke, but not in a way this tool can attribute to
	// the fix.
	VerdictFailed Verdict = "failed"
	// VerdictInconclusive means the test itself did not complete — a build that
	// could not reach a registry, a missing package manager, a timeout in the
	// harness. It is reported as its own outcome rather than as a failure of
	// the fix, because reporting infrastructure trouble as "this upgrade breaks
	// your app" is how a tool teaches people to ignore it.
	VerdictInconclusive Verdict = "inconclusive"
)

// Symptom is one recognised pattern in the candidate's output, with what it
// means and what to do about it.
type Symptom struct {
	Code       string `json:"code"`
	Evidence   string `json:"evidence"`
	Meaning    string `json:"meaning"`
	Attributed bool   `json:"attributed_to_fix"`
	Suggestion string `json:"suggestion,omitempty"`
}

type signature struct {
	code       string
	re         *regexp.Regexp
	meaning    string
	attributed bool
	suggestion string
}

// signatures map crash output to a diagnosis. These are the failure modes an
// upgrade actually produces, and naming them is most of the value: a developer
// reading "undefined symbol: EVP_PKEY_get_bn_param" in a log already knows they
// have a problem, but not that it is an ABI break caused by the package they
// just bumped.
var signatures = []signature{
	{
		code:       "undefined_symbol",
		re:         regexp.MustCompile(`undefined symbol:?\s+(\S+)`),
		meaning:    "the application was built against a different version of this library: a symbol it calls no longer exists",
		attributed: true,
		suggestion: "this is an ABI break — the dependent binary has to be rebuilt against the new version, or the upgrade has to stop at a version that keeps the symbol",
	},
	{
		code:       "missing_shared_object",
		re:         regexp.MustCompile(`error while loading shared libraries:\s+(\S+)|cannot open shared object file:?\s*([^\n]*)`),
		meaning:    "a shared library the application loads is no longer present under the name it expects, which usually means the soname changed",
		attributed: true,
		suggestion: "check whether the new package ships a different soname; if it does, every dependent needs rebuilding",
	},
	{
		code:       "glibc_version",
		re:         regexp.MustCompile(`GLIBC_[0-9.]+' not found|version ` + "`" + `GLIBC_[0-9.]+' not found`),
		meaning:    "the binary needs a newer glibc than this base image provides",
		attributed: true,
		suggestion: "the fix needs a newer base image, not just a package upgrade",
	},
	{
		code:       "python_import",
		re:         regexp.MustCompile(`(ModuleNotFoundError|ImportError):\s*([^\n]*)`),
		meaning:    "a Python module or name the application imports was moved or removed in the new version",
		attributed: true,
		suggestion: "check the package's changelog for the removed import and update the call site, or pin to the last version that keeps it",
	},
	{
		code:       "java_missing_class",
		re:         regexp.MustCompile(`(NoClassDefFoundError|ClassNotFoundException|NoSuchMethodError):?\s*([^\n]*)`),
		meaning:    "a class or method the application calls is gone from the new jar",
		attributed: true,
		suggestion: "this is the removed-API case: the call site has to change, or the upgrade has to stop at the last compatible major version",
	},
	{
		code:       "node_missing_module",
		re:         regexp.MustCompile(`Cannot find module\s+'([^']+)'|MODULE_NOT_FOUND`),
		meaning:    "a Node module the application requires is missing or was restructured in the new version",
		attributed: true,
		suggestion: "check whether the package moved the entry point or dropped a subpath export",
	},
	{
		code:       "permission_denied",
		re:         regexp.MustCompile(`[Pp]ermission denied`),
		meaning:    "the container could not access something it needs — often because the install layer changed file ownership",
		attributed: true,
		suggestion: "check the ownership of the files the install layer touched; the candidate runs as the image's own user, not root",
	},
	{
		code:       "config_schema",
		re:         regexp.MustCompile(`(unknown|unrecognized|invalid) (option|field|configuration|directive)\s*[:\s]\s*([^\n]*)`),
		meaning:    "the new version rejects configuration the old one accepted",
		attributed: true,
		suggestion: "the configuration file needs updating alongside the package",
	},
	{
		code:       "fix_version_unavailable",
		re:         regexp.MustCompile(`(?i)(no package [^\n]* available|unable to find a match[^\n]*|version ['"\x60]?[\w.+-]+['"\x60]? not found|no matching (distribution|version) found[^\n]*)`),
		meaning:    "the fixed version is not in the repositories this image is configured to use",
		attributed: true,
		suggestion: "the fix needs a newer base image, or a repository the build can actually reach — the version the advisory names does not exist here",
	},
	{
		code:       "deprecation",
		re:         regexp.MustCompile(`(?i)deprecat(ed|ion)[^\n]*`),
		meaning:    "the new version still works but warns about something the application does",
		attributed: false,
		suggestion: "not blocking, but worth a follow-up before the next major version removes it",
	},
	{
		code:       "oom",
		re:         regexp.MustCompile(`(?i)out of memory|OOMKilled|cannot allocate memory`),
		meaning:    "the candidate hit its memory ceiling",
		attributed: false,
		suggestion: "re-run with a higher --memory limit before concluding anything about the fix",
	},
}

// Scan finds recognised symptoms in container output.
func Scan(text string) []Symptom {
	var out []Symptom
	seen := map[string]bool{}
	for _, sig := range signatures {
		m := sig.re.FindStringSubmatch(text)
		if m == nil || seen[sig.code] {
			continue
		}
		seen[sig.code] = true
		out = append(out, Symptom{
			Code:       sig.code,
			Evidence:   strings.TrimSpace(firstNonEmpty(m)),
			Meaning:    sig.meaning,
			Attributed: sig.attributed,
			Suggestion: sig.suggestion,
		})
	}
	return out
}

// Attributed reports whether any symptom points at the change itself.
func Attributed(symptoms []Symptom) bool {
	for _, s := range symptoms {
		if s.Attributed {
			return true
		}
	}
	return false
}

// BaselineDiff is how the candidate's observed behaviour differs from what the
// agent recorded for the image it replaces.
type BaselineDiff struct {
	MissingExecutables []string `json:"missing_executables,omitempty"`
	MissingLibraries   []string `json:"missing_libraries,omitempty"`
	MissingPorts       []int    `json:"missing_ports,omitempty"`
	ExtraPorts         []int    `json:"extra_ports,omitempty"`
	// Comparable is false when there was no baseline to compare against, which
	// is reported rather than quietly skipped.
	Comparable bool `json:"comparable"`
}

// Empty reports whether the candidate matched the baseline.
func (d BaselineDiff) Empty() bool {
	return len(d.MissingExecutables) == 0 && len(d.MissingLibraries) == 0 &&
		len(d.MissingPorts) == 0 && len(d.ExtraPorts) == 0
}

// Summary describes the difference in one line.
func (d BaselineDiff) Summary() string {
	if !d.Comparable {
		return "no runtime baseline for this workload, so behavioural regressions would not show up here"
	}
	if d.Empty() {
		return "the candidate behaved like the recorded baseline: same binaries, same libraries, same listening ports"
	}
	var parts []string
	if len(d.MissingExecutables) > 0 {
		parts = append(parts, fmt.Sprintf("%d binary/binaries the baseline ran did not run: %s",
			len(d.MissingExecutables), strings.Join(d.MissingExecutables, ", ")))
	}
	if len(d.MissingLibraries) > 0 {
		parts = append(parts, fmt.Sprintf("%d librar(ies) the baseline loaded were not loaded: %s",
			len(d.MissingLibraries), strings.Join(d.MissingLibraries, ", ")))
	}
	if len(d.MissingPorts) > 0 {
		parts = append(parts, fmt.Sprintf("port(s) not listening: %v", sortedPorts(d.MissingPorts)))
	}
	if len(d.ExtraPorts) > 0 {
		parts = append(parts, fmt.Sprintf("new port(s) listening: %v", sortedPorts(d.ExtraPorts)))
	}
	return strings.Join(parts, "; ")
}

// CompareBaseline diffs observed behaviour against the recorded baseline.
func CompareBaseline(b *Baseline, observed Baseline) BaselineDiff {
	if b == nil {
		return BaselineDiff{}
	}
	d := BaselineDiff{Comparable: true}
	d.MissingExecutables = missing(b.Executables, observed.Executables)
	d.MissingLibraries = missing(b.Libraries, observed.Libraries)
	d.MissingPorts = missingPorts(b.ListenPorts, observed.ListenPorts)
	d.ExtraPorts = missingPorts(observed.ListenPorts, b.ListenPorts)
	return d
}

func missing(want, got []string) []string {
	set := make(map[string]bool, len(got))
	for _, g := range got {
		set[g] = true
	}
	var out []string
	for _, w := range want {
		if !set[w] {
			out = append(out, w)
		}
	}
	return out
}

func missingPorts(want, got []int) []int {
	set := make(map[int]bool, len(got))
	for _, g := range got {
		set[g] = true
	}
	var out []int
	for _, w := range want {
		if !set[w] {
			out = append(out, w)
		}
	}
	return out
}

func firstNonEmpty(m []string) string {
	if len(m) == 0 {
		return ""
	}
	for _, s := range m[1:] {
		if s != "" {
			return s
		}
	}
	return m[0]
}
