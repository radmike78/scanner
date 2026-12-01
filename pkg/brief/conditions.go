package brief

import "strings"

// Conditions are what an attack needs, read from a CVSS vector. Both v3 and
// v4 are read: the questions are the same, the letters differ slightly.
type Conditions struct {
	Version            string `json:"version"`
	AttackVector       string `json:"attack_vector"`       // network, adjacent, local, physical
	Complexity         string `json:"complexity"`          // low, high
	AttackRequirements string `json:"attack_requirements"` // v4: none, present
	PrivilegesRequired string `json:"privileges_required"` // none, low, high
	UserInteraction    string `json:"user_interaction"`    // none, required, passive, active
	ScopeChanged       bool   `json:"scope_changed,omitempty"`
	Confidentiality    string `json:"confidentiality"`
	Integrity          string `json:"integrity"`
	Availability       string `json:"availability"`
	Vector             string `json:"vector"`
}

// ParseConditions reads a CVSS v3.x or v4.0 vector.
func ParseConditions(vector string) (Conditions, bool) {
	vector = strings.TrimSpace(vector)
	if vector == "" {
		return Conditions{}, false
	}
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			m[strings.ToUpper(k)] = strings.ToUpper(v)
		}
	}
	c := Conditions{Version: m["CVSS"], Vector: vector}
	c.AttackVector = map[string]string{"N": "network", "A": "adjacent", "L": "local", "P": "physical"}[m["AV"]]
	c.Complexity = map[string]string{"L": "low", "H": "high"}[m["AC"]]
	c.PrivilegesRequired = map[string]string{"N": "none", "L": "low", "H": "high"}[m["PR"]]
	c.UserInteraction = map[string]string{"N": "none", "R": "required", "P": "passive", "A": "active"}[m["UI"]]
	lvl := map[string]string{"H": "high", "L": "low", "N": "none"}
	if strings.HasPrefix(c.Version, "4") {
		c.AttackRequirements = map[string]string{"N": "none", "P": "present"}[m["AT"]]
		c.Confidentiality, c.Integrity, c.Availability = lvl[m["VC"]], lvl[m["VI"]], lvl[m["VA"]]
		c.ScopeChanged = m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H"
		if c.AttackRequirements == "present" && c.Complexity == "low" {
			c.Complexity = "high" // v4 split v3's complexity in two; either one makes it conditional
		}
	} else {
		c.Confidentiality, c.Integrity, c.Availability = lvl[m["C"]], lvl[m["I"]], lvl[m["A"]]
		c.ScopeChanged = m["S"] == "C"
	}
	if c.AttackVector == "" || c.Confidentiality == "" {
		return Conditions{}, false
	}
	return c, true
}
