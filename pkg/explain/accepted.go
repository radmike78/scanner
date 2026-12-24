package explain

import (
	"fmt"
	"sort"
	"time"

	risks "github.com/radmike78/scanner/pkg/accept"
)

// AcceptedRisk is one vulnerability someone has decided to live with for
// now. It is not counted with the things to do, and it is not hidden: it
// is listed with who decided, why, and when the decision ends.
type AcceptedRisk struct {
	Vulnerability string `json:"vulnerability"`
	Package       string `json:"package,omitempty"`
	Image         string `json:"image"`
	Reason        string `json:"reason"`
	// Owner answers for the risk. By recorded the decision.
	Owner string    `json:"owner"`
	By    string    `json:"accepted_by"`
	Until time.Time `json:"until"`
	// Days is how many days are left, or how many ago it ended.
	Days int `json:"days"`
	// Exploited is set when a government catalogue records the flaw as
	// used in real attacks. Accepted or not, a reader should see that.
	Exploited bool `json:"exploited,omitempty"`
}

func acceptedView(in []risks.Covered, now time.Time) []AcceptedRisk {
	var out []AcceptedRisk
	seen := map[string]bool{}
	for _, c := range in {
		pkg := ""
		if c.Finding.Package != nil {
			pkg = c.Finding.Package.Name
		}
		key := c.Finding.RuleID + "\x00" + pkg + "\x00" + c.Image
		if seen[key] {
			continue
		}
		seen[key] = true
		days := int(c.Risk.Until.Sub(now).Hours() / 24)
		if days < 0 {
			days = -days
		}
		out = append(out, AcceptedRisk{Vulnerability: c.Finding.RuleID, Package: pkg, Image: c.Image, Reason: c.Risk.Reason, Owner: c.Risk.Owner,
			By: c.Risk.By, Until: c.Risk.Until, Days: days, Exploited: c.Finding.Threat.Exploited()})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Exploited != out[j].Exploited {
			return out[i].Exploited
		}
		return out[i].Until.Before(out[j].Until)
	})
	return out
}

// distinct counts vulnerabilities, not the packages each is in.
func distinct(in []AcceptedRisk) int {
	seen := map[string]bool{}
	for _, a := range in {
		seen[a.Vulnerability] = true
	}
	return len(seen)
}

// acceptedTakeaways are the sentences a reader needs before the counts
// mean anything: some things are not in them, and some are back.
func acceptedTakeaways(r *Report) []string {
	var out []string
	if n := distinct(r.Lapsed); n > 0 {
		out = append(out, fmt.Sprintf("The decision to accept %s has run out. %s counted again. See the Accepted risks tab.",
			plural(n, "vulnerability", "vulnerabilities"), map[bool]string{true: "It is", false: "They are"}[n == 1]))
	}
	if n := distinct(r.Accepted); n > 0 {
		s := fmt.Sprintf("%s been accepted for now and %s not counted here.", plural(n, "vulnerability has", "vulnerabilities have"), map[bool]string{true: "is", false: "are"}[n == 1])
		var hit []AcceptedRisk
		for _, a := range r.Accepted {
			if a.Exploited {
				hit = append(hit, a)
			}
		}
		attacked := distinct(hit)
		if attacked > 0 {
			s += fmt.Sprintf(" %d of them %s being used in real attacks.", attacked, map[bool]string{true: "is", false: "are"}[attacked == 1])
		}
		out = append(out, s+" See the Accepted risks tab.")
	}
	return out
}
