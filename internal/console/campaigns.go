package console

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// CampaignTask is a read-only projection of one persisted assessment and
// decision ledger. Only that ledger can grant authority for this case.
type CampaignTask struct {
	Job   string `json:"job"`
	Index int    `json:"index"`
}

// AssignmentRef binds a local scheduling request to an exact assessment and
// observed ledger length. The normal decision handler rechecks all permissions.
type AssignmentRef struct {
	Digest   string `json:"digest"`
	Revision int    `json:"revision"`
	Subject  string `json:"subject"`
}

type CampaignRow struct {
	PriorException  *CampaignTask `json:"prior_exception,omitempty"`
	ExceptionReview string        `json:"exception_review,omitempty"`
	exceptionAt     time.Time
	Assignment      *AssignmentRef   `json:"assignment,omitempty"`
	Deadline        *DeadlineHistory `json:"deadline_history,omitempty"`
	CampaignTask
	report.Identity
	Scope           *report.PackageScope `json:"package_scope,omitempty"`
	Captured        time.Time            `json:"captured"`
	Origin          string               `json:"origin"`
	Wave            int                  `json:"wave"`
	Action          string               `json:"action"`
	Priority        string               `json:"priority"`
	Change          string               `json:"change"`
	Held            bool                 `json:"held"`
	State           string               `json:"state"`
	Owner           string               `json:"owner,omitempty"`
	Due             string               `json:"due,omitempty"`
	Overdue         bool                 `json:"overdue"`
	Until           string               `json:"until,omitempty"`
	PriorClosure    *CampaignTask        `json:"prior_closure,omitempty"`
	Recurrence      bool                 `json:"recurrence"`
	engines, digest string
	affected        bool
	closed          time.Time
}

var ErrCampaignLimit = errors.New("campaign view capacity exceeded")

// Limit retained rows independently of the per-job upload and ledger limits.
const maxCampaignRows = 4096

// Keep the initial commitment and the latest seven transitions. The full
// ledger remains authoritative. Counts include every transition, even when
// older entries are left out of the campaign response.
const maxDeadlinePoints = 8

type DeadlineHistory struct {
	Changes        int             `json:"changes"`
	Extensions     int             `json:"extensions"`
	LateExtensions int             `json:"late_extensions"`
	Reopens        int             `json:"reopens"`
	Omitted        int             `json:"omitted"`
	Points         []DeadlinePoint `json:"points"`
}

type DeadlinePoint struct {
	At            time.Time `json:"at"`
	Change        string    `json:"change"`
	Due           string    `json:"due"`
	Outcome       string    `json:"outcome,omitempty"`
	Original      string    `json:"original_outcome,omitempty"`
	LateExtension bool      `json:"late_extension,omitempty"`
}

// These are reviewer decisions on an exact finding, never observations of a
// fix. Only a change of due date revises the commitment. Expiring an exception
// or changing the owner cannot reset the original deadline.
func deadlineHistories(events []Event, now time.Time) map[int]*DeadlineHistory {
	byTask := make(map[int]*DeadlineHistory)
	for _, e := range events {
		// Ledger replay validates ordering. A concurrent write can occur
		// after the snapshot time. Do not claim an outcome for that task.
		if e.At.After(now) {
			delete(byTask, e.Index)
			continue
		}
		h := byTask[e.Index]
		if h == nil {
			if e.Action != "assign" {
				continue
			}
			byTask[e.Index] = &DeadlineHistory{Points: []DeadlinePoint{{At: e.At.UTC(), Change: "assigned", Due: e.Due}}}
			continue
		}
		prev := h.Points[len(h.Points)-1]
		point := DeadlinePoint{At: e.At.UTC(), Due: prev.Due}
		switch e.Action {
		case "assign":
			if prev.Due == e.Due {
				continue
			}
			h.Changes++
			point.Change, point.Due = "shortened", e.Due
			// Assignment validation requires canonical UTC calendar dates.
			if prev.Due < e.Due {
				h.Extensions++
				point.Change = "extended"
				if !validDate(prev.Due, e.At) {
					h.LateExtensions++
					point.LateExtension = true
				}
			}
		case "close":
			point.Change = "closed"
			point.Outcome = deadlineOutcome(prev.Due, e.At)
			point.Original = deadlineOutcome(h.Points[0].Due, e.At)
		case "reopen":
			// A reopen can also withdraw a request or exception. Only a
			// previously closed task enters this measure.
			if prev.Change != "closed" {
				continue
			}
			point.Change = "reopened"
			h.Reopens++
		default:
			continue
		}
		if len(h.Points) == maxDeadlinePoints {
			copy(h.Points[1:], h.Points[2:])
			h.Points = h.Points[:maxDeadlinePoints-1]
			h.Omitted++
		}
		h.Points = append(h.Points, point)
	}
	return byTask
}

func deadlineOutcome(due string, at time.Time) string {
	if validDate(due, at) {
		return "on_time"
	}
	return "late"
}

type LocalCampaigns struct {
	rows []CampaignRow
}

func (d *LocalCampaigns) Add(ctx context.Context, backend ReviewBackend, job, origin string, now time.Time) error {
	return d.AddWithResearch(ctx, backend, job, origin, now, nil, false)
}

// AddWithResearch applies the same public facts and planning holds as the
// image review. Never project a repository-specific workload onto other tags.
func (d *LocalCampaigns) AddWithResearch(ctx context.Context, backend ReviewBackend, job, origin string, now time.Time, index *report.Research, offline bool) error {
	_, err := d.ReplayAssessment(ctx, backend, job, origin, now, index, offline)
	return err
}

// ReplayAssessment uses the same verified source and ledger for the campaign
// and coverage summaries, without rereading either between projections.
func (d *LocalCampaigns) ReplayAssessment(ctx context.Context, backend ReviewBackend, job, origin string, now time.Time, index *report.Research, offline bool) (*report.Portfolio, error) {
	ws, err := localWorkspace(ctx, backend)
	if err != nil {
		return nil, err
	}
	if offline {
		ws.portfolio.UseOfflineCoverage()
	}
	if index != nil || offline {
		ws.portfolio.AttachResearch(index, now)
		ws.portfolio.ExplainAt(now)
	}
	return ws.portfolio, d.collect(ws, job, origin, now)
}

func (d *LocalCampaigns) collect(ws *workspace, job, origin string, now time.Time) error {
	p := ws.portfolio
	history := deadlineHistories(ws.events, now)
	engines := make(map[string][]string)
	for _, run := range p.Coverage {
		engines[run.Asset] = append(engines[run.Asset], run.Engine)
	}
	engineSets := make(map[string]string)
	for asset, names := range engines {
		slices.Sort(names)
		engineSets[asset] = strings.Join(names, "\x00")
	}
	for _, c := range p.Campaigns {
		if len(c.Findings) > maxCampaignRows-len(d.rows) {
			return ErrCampaignLimit
		}
		for _, i := range c.Findings {
			f := p.Findings[i]
			a, last := ws.assignments[i], ws.last[i]
			state := pending(last, now)
			if state == "" {
				state = "open"
			}
			r := CampaignRow{
				CampaignTask: CampaignTask{job, i}, Identity: f.Identity, Scope: f.Package,
				Origin: origin, Captured: p.Captured, Wave: c.Wave, Action: c.Action,
				Priority: f.Risk.Level, Change: c.ChangeRisk, Held: len(c.Blocks) > 0,
				State: state, Owner: a.Owner, Due: a.Due, Until: last.Until,
				Deadline: history[i],
				Overdue:  a.Due != "" && state != "close" && !validDate(a.Due, now.UTC()),
				digest:   p.Digest, engines: engineSets[f.Asset],
			}
			if !ws.blocked && !f.Intelligence.Incident && !f.Conflict && f.Proposal != "" && f.Decision == nil && state != "close" && state != "evidence" && state != "exception" && state != "request" && len(ws.events) < maxEvents {
				r.Assignment = &AssignmentRef{Digest: p.Digest, Revision: len(ws.events), Subject: subject(f)}
			}
			if state == "grant" || state == "exception" {
				r.exceptionAt = last.At
				switch {
				case last.At.After(now):
					r.ExceptionReview = "Decision arrived after this report started. Refresh before relying on it."
				case f.Intelligence.Incident || f.Intelligence.Confidence == "conflicting" || f.Conflict:
					r.ExceptionReview = "The evidence indicates a conflict or an incident review. Reassess the exception."
				case !r.Overdue && (f.Overlap.Expected == 0 || f.Overlap.Complete != f.Overlap.Expected || len(f.Overlap.Disagreements) > 0):
					r.ExceptionReview = "Scanner coverage is incomplete or disputed. Reassess the exception against the original evidence."
				case f.Intelligence.Wild:
					r.ExceptionReview = "Exploitation is reported. Reassess the exception against the latest evidence."
				case r.Overdue:
					r.ExceptionReview = "The deadline has passed. An exception does not extend it."
				}
			}
			if state == "close" {
				r.closed = last.At
			}
			if !f.Conflict && !f.Intelligence.Incident && f.Decision == nil && f.Proposal != "" && f.Intelligence.Confidence != "conflicting" &&
				f.Overlap.Complete == f.Overlap.Expected && f.Overlap.Expected > 0 &&
				len(f.Overlap.Disagreements) == 0 && !p.Captured.After(now) {
				r.affected = slices.ContainsFunc(f.Evidence, func(e report.Evidence) bool {
					return e.Status == "complete" && e.Disposition == "affected"
				})
			}
			d.rows = append(d.rows, r)
		}
	}
	return nil
}

// Rows keeps all historical cases visible, including unresolved older tasks.
// A later explicit affected observation can reopen review, never a permit.
// An imported capture time and disposition are claims, not independent proof.
func (d *LocalCampaigns) Rows() []CampaignRow {
	type match struct {
		report.Identity
		scope                   report.PackageScope
		origin, action, engines string
	}
	rows := d.rows
	slices.SortFunc(rows, func(a, b CampaignRow) int {
		return cmp.Or(a.Captured.Compare(b.Captured), cmp.Compare(a.Job, b.Job), cmp.Compare(a.Index, b.Index))
	})
	closures := make(map[match]*CampaignRow)
	exceptions := make(map[match]*CampaignRow)
	for i := range rows {
		r := &rows[i]
		if r.Scope == nil || r.engines == "" {
			continue
		}
		k := match{r.Identity, *r.Scope, r.Origin, r.Action, r.engines}
		// Compare the observed scope, regardless of changed scanner selections or proposed fixes.
		// An association only prompts review. Never copy approval or expiry.
		priorKey := match{Identity: r.Identity, scope: *r.Scope, origin: r.Origin}
		former := exceptions[priorKey]
		if former != nil && former.digest != r.digest && former.Captured.Before(r.Captured) && former.exceptionAt.Before(r.Captured) &&
			(r.State == "open" || r.State == "reopen" || r.State == "request") {
			prevTask := former.CampaignTask
			r.PriorException = &prevTask
			r.ExceptionReview = "An earlier exception does not cover this assessment. Review the new evidence."
		}
		if r.State == "grant" && !r.exceptionAt.IsZero() && (former == nil || r.exceptionAt.After(former.exceptionAt)) {
			exceptions[priorKey] = r
		}
		prev := closures[k]
		if prev != nil && prev.Captured.Before(r.Captured) && prev.closed.Before(r.Captured) && prev.digest != r.digest && r.affected {
			prior := prev.CampaignTask
			r.PriorClosure = &prior
			r.Recurrence = true
			if r.State == "open" {
				r.State = "reopen"
			}
		}
		if !r.closed.IsZero() && (prev == nil || r.closed.After(prev.closed)) {
			closures[k] = r
		}
	}
	ranks := []string{"Urgent", "High", "Review", "Routine", "Reviewed"}
	slices.SortStableFunc(rows, func(a, b CampaignRow) int {
		if (a.State == "close") != (b.State == "close") {
			if a.State == "close" {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(slices.Index(ranks, a.Priority), slices.Index(ranks, b.Priority)), b.Captured.Compare(a.Captured))
	})
	return rows
}
