package console

import "time"

// This is an explicit administrator-issued mandate for a single pending
// exception. No decision request can supply, change or forward the mandate.
type exceptionMandate struct {
	Sponsor  string    `json:"sponsor"`
	Digest   string    `json:"digest"`
	Revision int       `json:"revision"`
	Subject  string    `json:"subject"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
}

func (m member) validMandate(t tenant, ws *workspace) bool {
	d := m.Delegation
	if m.Role != "delegate" {
		return d == nil
	}
	if d == nil || ws.current != nil || ws.portfolio == nil || d.Digest != ws.portfolio.Digest || d.Revision < 1 || d.Revision >= maxEvents ||
		!keyPattern.MatchString(d.Subject) || d.Sponsor == m.ID || !idPattern.MatchString(d.Sponsor) ||
		d.Start.IsZero() || !d.Start.Before(d.End) || d.End.Sub(d.Start) > 7*24*time.Hour {
		return false
	}
	// Require an existing exception, even on a later restart. Unrelated
	// ledger updates consume the permitted revision and cannot revive it.
	if d.Revision > len(ws.events) || t.Checkpoint == nil || t.Checkpoint.Events < d.Revision || !ws.matches(t.Checkpoint) {
		return false
	}
	seen := false
	for i := d.Revision - 1; i >= 0; i-- {
		e := ws.events[i]
		if e.Subject == d.Subject {
			if e.Action != "exception" || e.Actor == m.ID || e.Actor == d.Sponsor {
				return false
			}
			seen = true
			break
		}
	}
	for _, sponsor := range t.Members {
		if sponsor.ID == d.Sponsor && sponsor.Role == "approver" && sponsor.Delegation == nil {
			return seen
		}
	}
	return false
}

func (d *exceptionMandate) active(at time.Time) bool {
	return d != nil && !at.Before(d.Start) && at.Before(d.End)
}

func (d *exceptionMandate) permits(ws *workspace, e Event) bool {
	return d.active(e.At) && (e.Action == "grant" || e.Action == "decline") &&
		d.Digest == ws.portfolio.Digest && d.Subject == e.Subject && d.Revision == len(ws.events) && d.matchesRequest(ws, e.Index)
}

func (d *exceptionMandate) matchesRequest(ws *workspace, index int) bool {
	for i := len(ws.events) - 1; i >= 0; i-- {
		e := ws.events[i]
		if e.Subject == d.Subject {
			return e.Index == index && e.Action == "exception"
		}
	}
	return false
}

// Never expose key fingerprints, directory IDs, paths or token claims.
func (p principal) credentialSummary() string {
	label := "Client certificate"
	if p.Subject != "" {
		label += " and broker token"
	}
	if p.Next == "" {
		return label
	}
	if p.Key == p.Next {
		return label + " · Replacement key in use"
	}
	return label + " · Current key retires " + p.Retire
}
