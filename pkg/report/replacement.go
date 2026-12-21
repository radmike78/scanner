package report

import (
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/match"
	"github.com/radmike78/scanner/pkg/plan"
)

// ReplacementCheck compares a proposal with already approved public records.
// A hit can veto an edit. An empty match set can never authorize one.
type ReplacementCheck struct {
	Version   string   `json:"version"`
	Basis     string   `json:"basis"`
	Total     int      `json:"total"`
	Conflicts []string `json:"conflicts,omitempty"`
}

func replacementKey(k coordinate) coordinate {
	if k.kind == "pypi" {
		k.name = plan.PythonName(k.name)
	}
	return k
}

// The private index includes advisories absent from this workload. Only
// identifiers relevant to the exact proposed version enter the projection.
func (p *Portfolio) replacement(f *Instance, now time.Time) *ReplacementCheck {
	idx := p.Research
	if idx == nil || now.Before(idx.Retrieved) || !now.Before(idx.Expires) {
		return nil
	}
	o := f.Response
	r := o.Review
	kind, name := technology(f)
	switch kind {
	case "python":
		kind = "pypi"
	case "java":
		kind = "maven"
	case "pypi", "maven", "npm", "golang", "cargo", "gem", "nuget":
	default:
		// An upstream comparison cannot adjudicate a distribution backport.
		return nil
	}
	check := &ReplacementCheck{}
	if r != nil && r.Support != nil && r.Status == "affected" && r.Support.Method == "update" && now.Before(r.Support.Until) {
		check.Version, check.Basis = r.Target, "Reviewed replacement"
		if r.Source != "" {
			name = r.Source
		}
	} else if m := o.PackageMatch; m != nil && m.State == "listed affected" && m.Boundary != "" {
		check.Version, check.Basis = m.Boundary, "Historical fix boundary"
		name = m.Name
	} else {
		return nil
	}
	version := check.Version
	if kind == "golang" {
		version = strings.TrimPrefix(version, "v")
	}
	if !numericRelease.MatchString(version) || name == "" {
		return nil
	}
	key := replacementKey(coordinate{kind, name, version})
	ids := idx.blockers(key)
	check.Total = len(ids)
	check.Conflicts = slices.Clone(ids[:min(8, len(ids))])
	return check
}

// Called only during construction of the bounded, signature-verified index.
func (r *Research) indexReplacement(k coordinate, id string) {
	if r.replacements == nil {
		r.replacements = map[coordinate][]string{}
	}
	key := replacementKey(k)
	ids := r.replacements[key]
	i, found := slices.BinarySearch(ids, id)
	if !found {
		r.replacements[key] = slices.Insert(ids, i, id)
	}
}

// PinComparison reports only positive evidence from the current local index.
// An unlisted version has unknown coverage. A historical boundary is not a
// current vendor support recommendation.
type PinComparison struct {
	Package   string   `json:"package"`
	Installed string   `json:"installed"`
	Target    string   `json:"target"`
	Affected  []string `json:"affected,omitempty"`
	Conflicts []string `json:"conflicts,omitempty"`
}

func (r *Research) ComparePins(kind string, pins map[string][2]string, now time.Time) []PinComparison {
	if r == nil || now.Before(r.Retrieved) || !now.Before(r.Expires) {
		return nil
	}
	ids := func(name, version string) []string {
		return slices.Clone(r.replacements[replacementKey(coordinate{kind, name, version})])
	}
	var out []PinComparison
	for name, pair := range pins {
		out = append(out, PinComparison{name, pair[0], pair[1], ids(name, pair[0]), r.blockers(coordinate{kind, name, pair[1]})})
	}
	slices.SortFunc(out, func(a, b PinComparison) int { return strings.Compare(a.Package, b.Package) })
	return out
}

// Never use a range veto to claim an installed version is affected or a
// boundary is supported. Distribution packages do not enter this index.
type repairInterval struct{ kind, name, family, id, lower, fix string }

func (r *Research) blockers(k coordinate) []string {
	k = replacementKey(k)
	ids := slices.Clone(r.replacements[k])
	if !stableRelease.MatchString(k.version) {
		return ids
	}
	v := k.version
	k.version = ""
	for _, entry := range r.limits[k] {
		if match.Compare(entry.family, v, entry.lower) >= 0 && match.Compare(entry.family, v, entry.fix) < 0 {
			ids = append(ids, entry.id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
