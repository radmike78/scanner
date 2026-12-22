package integrate

import "sort"

// Field is one setting or secret a kind of integration takes.
type Field struct {
	Name    string `json:"name"`
	Meaning string `json:"meaning"`
}

// KindInfo describes a kind of integration, for a form that adds one.
type KindInfo struct {
	Kind     Kind    `json:"kind"`
	Summary  string  `json:"summary"`
	Settings []Field `json:"settings"`
	Secrets  []Field `json:"secrets"`
	// Require lists what must be given: at least one name from each group.
	Require [][]string `json:"require"`
}

// Describe returns what a kind needs.
func Describe(k Kind) KindInfo {
	s := specs[k]
	list := func(m map[string]string) []Field {
		out := make([]Field, 0, len(m))
		for name, meaning := range m {
			out = append(out, Field{name, meaning})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	}
	return KindInfo{Kind: k, Summary: s.Summary, Settings: list(s.Settings), Secrets: list(s.Secrets), Require: s.Require}
}
