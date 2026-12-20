package report

import (
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
)

// ExceptionPolicy is local authorization data. It is not part of an uploaded
// portfolio. Omission preserves the original ledger date checks. Zero days
// explicitly disables a new request or grant in the matching scope.
type ExceptionPolicy struct {
	Maximum      *int           `json:"maximum_days"`
	Priorities   map[string]int `json:"priorities,omitempty"`
	Applications map[string]int `json:"applications,omitempty"`
	Assets       map[string]int `json:"assets,omitempty"`
}

func (p *ExceptionPolicy) UnmarshalJSON(raw []byte) error {
	type wire ExceptionPolicy
	var v wire
	if json.Unmarshal(raw, &v, json.RejectUnknownMembers(true)) != nil || v.Maximum == nil || !ExceptionPolicy(v).Valid() {
		return errors.New("invalid exception duration policy")
	}
	*p = ExceptionPolicy(v)
	return nil
}

func (p ExceptionPolicy) Valid() bool {
	if p.Maximum == nil {
		return p.Priorities == nil && p.Applications == nil && p.Assets == nil
	}
	if *p.Maximum < 0 || *p.Maximum > 3660 {
		return false
	}
	for _, group := range []map[string]int{p.Priorities, p.Applications, p.Assets} {
		if len(group) > 4096 {
			return false
		}
		for label, days := range group {
			if len(label) == 0 || len(label) > 256 || strings.TrimSpace(label) != label || strings.IndexFunc(label, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 || days < 0 || days > *p.Maximum {
				return false
			}
		}
	}
	for level := range p.Priorities {
		if !slices.Contains([]string{"Urgent", "High", "Review", "Routine", "Reviewed"}, level) {
			return false
		}
	}
	return true
}

// Days returns the strictest matching limit. Unknown priority cannot fall
// through to a more permissive tier. Unconfigured policies return -1.
func (p ExceptionPolicy) Days(id Identity, priority string) int {
	if p.Maximum == nil {
		return -1
	}
	if !slices.Contains([]string{"Urgent", "High", "Review", "Routine", "Reviewed"}, priority) {
		return 0
	}
	limit := *p.Maximum
	if m, yes := p.Priorities[priority]; yes {
		limit = min(limit, m)
	}
	if m, yes := p.Applications[id.App]; yes {
		limit = min(limit, m)
	}
	if m, yes := p.Assets[id.Asset]; yes {
		limit = min(limit, m)
	}
	return limit
}

// A request starts on its recorded UTC day. Waiting for approval cannot
// extend it, and granting must not reset the timer.
func InExceptionWindow(days int, request time.Time, until string) bool {
	if days < 0 {
		return true
	}
	end, err := time.Parse(time.DateOnly, until)
	day := request.UTC().Truncate(24 * time.Hour)
	return days > 0 && !request.IsZero() && err == nil && !end.Before(day) && end.Before(day.AddDate(0, 0, days))
}
