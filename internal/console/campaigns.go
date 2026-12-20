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
	Assignment *AssignmentRef `json:"assignment,omitempty"`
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

type LocalCampaigns struct {
	rows []CampaignRow
}

func (d *LocalCampaigns) Add(ctx context.Context, backend ReviewBackend, job, origin string, now time.Time) error {
	return d.AddWithResearch(ctx, backend, job, origin, now, nil, false)
}

// AddWithResearch applies the same public facts and planning holds as the
// image review. Never project a repository-specific workload onto other tags.
func (d *LocalCampaigns) AddWithResearch(ctx context.Context, backend ReviewBackend, job, origin string, now time.Time, index *report.Research, offline bool) error {
	ws, err := localWorkspace(ctx, backend)
	if err != nil {
		return err
	}
	if offline {
		ws.portfolio.UseOfflineCoverage()
	}
	if index != nil || offline {
		ws.portfolio.AttachResearch(index, now)
		ws.portfolio.ExplainAt(now)
	}
	return d.collect(ws, job, origin, now)
}

func (d *LocalCampaigns) collect(ws *workspace, job, origin string, now time.Time) error {
	p := ws.portfolio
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
				Overdue: a.Due != "" && state != "close" && !validDate(a.Due, now.UTC()),
				digest:  p.Digest, engines: engineSets[f.Asset],
			}
			if !ws.blocked && !f.Intelligence.Incident && !f.Conflict && f.Proposal != "" && f.Decision == nil && state != "close" && state != "evidence" && state != "exception" && state != "request" && len(ws.events) < maxEvents {
				r.Assignment = &AssignmentRef{Digest: p.Digest, Revision: len(ws.events), Subject: subject(f)}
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
	for i := range rows {
		r := &rows[i]
		if r.Scope == nil || r.engines == "" {
			continue
		}
		k := match{r.Identity, *r.Scope, r.Origin, r.Action, r.engines}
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
