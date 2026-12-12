package verify

import (
	"encoding/json/v2"
	"regexp"
	"strings"
)

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// A manager's output is a claim by the candidate, never a trusted attestation.
// Check only the requested package's exact version field. Reject ambiguous
// results (for example parallel installations or repeated metadata fields).
func matchesVersion(c Change, output string) bool {
	got := strings.TrimSpace(output)
	if c.Package == "" || c.To == "" || got == "" {
		return false
	}
	switch c.Manager {
	case ManagerDNF, ManagerYUM, ManagerMicroDNF:
		return got == c.To
	case ManagerAPT:
		return got == "installed "+c.To
	case ManagerAPK:
		return got == c.Package+"-"+c.To
	case ManagerGem:
		return got == c.Package+" ("+c.To+")"
	case ManagerPip:
		name, version := "", ""
		for line := range strings.SplitSeq(got, "\n") {
			key, value, found := strings.Cut(line, ":")
			if !found {
				continue
			}
			switch key {
			case "Name":
				if name != "" || strings.TrimSpace(value) == "" {
					return false
				}
				name = strings.TrimSpace(value)
			case "Version":
				if version != "" || strings.TrimSpace(value) == "" {
					return false
				}
				version = strings.TrimSpace(value)
			}
		}
		normalize := func(s string) string { return pythonSeparators.ReplaceAllString(strings.ToLower(s), "-") }
		return normalize(name) == normalize(c.Package) && version == c.To
	case ManagerNPM:
		var listing struct {
			Dependencies map[string]struct {
				Version  string   `json:"version"`
				Invalid  any      `json:"invalid"`
				Missing  bool     `json:"missing"`
				Problems []string `json:"problems"`
			} `json:"dependencies"`
			Problems []string `json:"problems"`
		}
		if json.Unmarshal([]byte(got), &listing) != nil || len(listing.Problems) > 0 {
			return false
		}
		dep, ok := listing.Dependencies[c.Package]
		return ok && dep.Version == c.To && dep.Invalid == nil && !dep.Missing && len(dep.Problems) == 0
	}
	return false
}
