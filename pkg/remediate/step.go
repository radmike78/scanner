package remediate

import (
	"strconv"
	"strings"

	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
)

// Delta compares the leading numbers of two versions. It answers only when
// both look like major.minor.patch; anything else is unknown.
func Delta(from, to string) SemverDelta {
	a, okA := leading(from)
	b, okB := leading(to)
	if !okA || !okB {
		return DeltaUnknown
	}
	switch {
	case a[0] != b[0]:
		return DeltaMajor
	case a[1] != b[1]:
		// Below 1.0 a project may break compatibility in a minor release.
		if a[0] == 0 {
			return DeltaMajor
		}
		return DeltaMinor
	default:
		return DeltaPatch
	}
}

func leading(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "go")
	if i := strings.IndexAny(v, "-+~ "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return out, false
	}
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// HighestFix returns the finding whose fixed version is the highest, by
// the ordering of the package's own kind. One library can have several
// vulnerabilities, each fixed in a different version, and anything lower
// than the highest leaves one open.
func HighestFix(fs []finding.Finding) (finding.Finding, bool) {
	var lead finding.Finding
	found := false
	for _, f := range fs {
		if f.Package == nil || f.FixedVersion == "" {
			continue
		}
		if !found || match.Compare(f.Package.Type, f.FixedVersion, lead.FixedVersion) > 0 {
			lead, found = f, true
		}
	}
	return lead, found
}

// WithinLine finds the highest fix that stays on the version line in use:
// the same major version, and below 1.0 the same minor. It returns that
// version and the vulnerabilities it closes.
func WithinLine(fs []finding.Finding) (version string, closes []string, ok bool) {
	small := func(f finding.Finding) bool {
		d := Delta(f.Package.Version, f.FixedVersion)
		return d == DeltaPatch || d == DeltaMinor
	}
	for _, f := range fs {
		if f.Package == nil || f.FixedVersion == "" || !small(f) || match.Compare(f.Package.Type, f.FixedVersion, f.Package.Version) <= 0 {
			continue
		}
		if version == "" || match.Compare(f.Package.Type, f.FixedVersion, version) > 0 {
			version = f.FixedVersion
		}
	}
	if version == "" {
		return "", nil, false
	}
	for _, f := range fs {
		if f.Package != nil && f.FixedVersion != "" && small(f) && match.Compare(f.Package.Type, f.FixedVersion, version) <= 0 {
			closes = append(closes, f.RuleID)
		}
	}
	return version, closes, len(closes) > 0
}

// MajorLine names the version line a version is on: "1.x" for 1.26.5.
func MajorLine(v string) string {
	if l, ok := leading(v); ok {
		return strconv.Itoa(l[0]) + ".x"
	}
	return v
}
