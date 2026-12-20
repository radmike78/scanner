package console

import (
	"strings"
	"time"
)

// Dates are inclusive UTC calendar dates. The original deadline remains in
// force for reporting, even while an exception is active.
type fields struct {
	Owner    string `json:"owner,omitempty"`
	Due      string `json:"due,omitempty"`
	Until    string `json:"until,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

func validDate(s string, at time.Time) bool {
	day, err := time.Parse(time.DateOnly, s)
	return err == nil && at.Before(day.AddDate(0, 0, 1))
}

func pending(e Event, at time.Time) string {
	switch e.Action {
	case "grant", "exception":
		if !validDate(e.Until, at) {
			return "expired"
		}
	}
	return e.Action
}

// Replaying a log checks transitions at the original server time, independent
// of today's role assignments and of when an exception happens to expire.
func (ws *workspace) transition(e Event, role string) bool {
	prev := ws.last[e.Index]
	current := pending(prev, e.At)
	owner := ws.assignments[e.Index].Owner
	independent := role == "approver" && prev.Actor != e.Actor && prev.Key != e.Key && owner != e.Actor
	if e.DelegatedBy != "" && (!idPattern.MatchString(e.DelegatedBy) || e.DelegatedBy == e.Actor || e.DelegatedBy == prev.Actor || e.DelegatedBy == owner || (e.Action != "grant" && e.Action != "decline")) {
		return false
	}
	analyst := role == "analyst" && (owner == "" || owner == e.Actor)
	open := current == "" || current == "reject" || current == "decline" || current == "expired" || current == "reopen"
	empty := e.fields == (fields{})
	if len(ws.events) > 0 && e.At.Before(ws.events[len(ws.events)-1].At) {
		return false
	}
	switch e.Action {
	case "assign":
		return role == "analyst" && current != "close" && current != "evidence" && current != "exception" && current != "request" && idPattern.MatchString(e.Owner) && validDate(e.Due, e.At) && e.Until == "" && e.Evidence == ""
	case "request":
		return empty && analyst && open
	case "approve", "reject":
		return empty && independent && current == "request"
	case "exception":
		return analyst && owner != "" && open && e.fields == (fields{Until: e.Until}) && validDate(e.Until, e.At)
	case "grant", "decline":
		return independent && current == "exception" && e.fields == (fields{Until: prev.Until})
	case "evidence":
		return analyst && owner != "" && (current == "approve" || current == "return") && e.fields == (fields{Evidence: e.Evidence}) && keyPattern.MatchString(e.Evidence) && e.Evidence != strings.Repeat("0", 64) && e.Evidence != ws.portfolio.Digest && e.Evidence != e.Subject && !ws.originals[e.Evidence]
	case "close":
		return independent && current == "evidence" && e.fields == (fields{Evidence: prev.Evidence})
	case "return":
		return empty && independent && current == "evidence"
	case "reopen":
		return empty && (role == "analyst" || role == "approver") && (current == "close" || current == "grant" || current == "exception" || current == "request")
	}
	return false
}

func (ws *workspace) record(e Event) {
	if e.Action == "assign" {
		ws.assignments[e.Index] = e
	} else {
		ws.last[e.Index] = e
	}
}

func roleFor(e Event) string {
	switch e.Action {
	case "approve", "reject", "grant", "decline", "return", "close":
		return "approver"
	default:
		return "analyst"
	}
}
