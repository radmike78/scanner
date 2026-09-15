package match

import (
	"math"
	"strings"
)

// CVSS31BaseScore computes the CVSS v3.1 base score from a vector string.
//
// The arithmetic is implemented rather than the score taken on trust, for one
// reason: this tool asks people to believe its rankings, and a number it cannot
// derive from a vector it can show them is a number they cannot check. The
// formula is from the CVSS v3.1 specification, section 7.1.
func CVSS31BaseScore(vector string) (float64, bool) {
	m := map[string]string{}
	for _, part := range strings.Split(strings.TrimSpace(vector), "/") {
		k, v, ok := strings.Cut(part, ":")
		if ok {
			m[strings.ToUpper(k)] = strings.ToUpper(v)
		}
	}
	if !strings.HasPrefix(strings.ToUpper(vector), "CVSS:3") {
		return 0, false
	}

	av, ok := lookup(m, "AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if !ok {
		return 0, false
	}
	ac, ok := lookup(m, "AC", map[string]float64{"L": 0.77, "H": 0.44})
	if !ok {
		return 0, false
	}
	ui, ok := lookup(m, "UI", map[string]float64{"N": 0.85, "R": 0.62})
	if !ok {
		return 0, false
	}
	c, ok := lookup(m, "C", cia)
	if !ok {
		return 0, false
	}
	i, ok := lookup(m, "I", cia)
	if !ok {
		return 0, false
	}
	a, ok := lookup(m, "A", cia)
	if !ok {
		return 0, false
	}
	scope := m["S"]
	if scope != "C" && scope != "U" {
		return 0, false
	}
	changed := scope == "C"

	// Privileges Required is scored differently when scope changes, because a
	// low-privileged attacker who can escape the component is worth more.
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok := lookup(m, "PR", prTable)
	if !ok {
		return 0, false
	}

	iss := 1 - ((1 - c) * (1 - i) * (1 - a))
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}

	exploitability := 8.22 * av * ac * pr * ui
	score := impact + exploitability
	if changed {
		score = 1.08 * score
	}
	if score > 10 {
		score = 10
	}
	return roundUp(score), true
}

var cia = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}

func lookup(m map[string]string, key string, table map[string]float64) (float64, bool) {
	v, ok := table[m[key]]
	return v, ok
}

// roundUp is CVSS's own rounding: always up, to one decimal place. Using
// ordinary rounding here would disagree with every other tool by a tenth.
func roundUp(x float64) float64 {
	i := int(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return (math.Floor(float64(i)/10000) + 1) / 10
}
