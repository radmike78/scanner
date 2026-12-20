package platform

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/radmike78/scanner/pkg/report"
)

const MaxFleetItems = 20000

var rootID = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
var priorities = []string{"Urgent", "High", "Review", "Routine", "Reviewed"}

type FleetPlan struct {
	Exceptions report.ExceptionPolicy `json:"exception_policy,omitzero"`
	Remind     int                    `json:"reminder_hours,omitempty"`
	research   *report.Research
	Tenant     string            `json:"tenant"`
	Hours      map[string]int    `json:"sla_hours"`
	Owners     map[string]string `json:"owners"`
	Targets    []FleetTarget     `json:"targets"`
}
type FleetTarget struct {
	Root     string `json:"baseline"`
	Workload string `json:"workload"`
	App      string `json:"application"`
}

func labelOK(v string) bool {
	return len(v) > 0 && len(v) <= 256 && v == strings.TrimSpace(v) && strings.IndexFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func (p FleetPlan) valid(tenant string) bool {
	if !p.Exceptions.Valid() || p.Remind < 0 || p.Remind > 168 || p.Tenant != tenant || len(p.Targets) == 0 || len(p.Targets) > 4096 || len(p.Hours) != 4 {
		return false
	}
	last := 0
	for _, name := range priorities[:4] {
		n := p.Hours[name]
		if n < 1 || n > 8760 || n < last {
			return false
		}
		last = n
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if !rootID.MatchString(t.Root) || seen[t.Root] || !labelOK(t.App) || !labelOK(t.Workload) || !labelOK(p.Owners[t.App]) {
			return false
		}
		seen[t.Root] = true
	}
	return true
}

type FleetTask struct {
	Requested       *time.Time                `json:"exception_requested_at,omitempty"`
	ExceptionReview string                    `json:"exception_review,omitempty"`
	DeadlineSoon    bool                      `json:"deadline_soon,omitempty"`
	ExceptionSoon   bool                      `json:"exception_soon,omitempty"`
	Match           *report.PackageAssessment `json:"package_match,omitempty"`
	Research        string                    `json:"research_sha256,omitempty"`
	report.Identity
	Job      string    `json:"job"`
	Campaign string    `json:"campaign"`
	Priority string    `json:"priority"`
	Action   string    `json:"action"`
	Held     bool      `json:"held"`
	First    time.Time `json:"first_observed"`
	Due      time.Time `json:"due"`
	Owner    string    `json:"owner"`
	State    string    `json:"progress"`
	Until    string    `json:"exception_until,omitempty"`
	Overdue  bool      `json:"overdue"`
	Missing  bool      `json:"missing_from_latest"`
}
type fleetRecord struct {
	Revision string `json:"research_sha256,omitempty"`
	FleetTarget
	Job   string      `json:"job"`
	Tasks []FleetTask `json:"tasks"`
}
type FleetAlert struct {
	report.Identity
	Workload  string    `json:"workload"`
	Kind      string    `json:"change"`
	Priority  string    `json:"priority"`
	Action    string    `json:"action"`
	Owner     string    `json:"owner"`
	Due       time.Time `json:"due"`
	Reference string    `json:"reference,omitempty"`
}
type FleetBatch struct {
	Sequence int64        `json:"sequence"`
	Recorded time.Time    `json:"recorded"`
	Root     string       `json:"baseline"`
	Job      string       `json:"job"`
	Alerts   []FleetAlert `json:"notices"`
}

func (s *Store) FleetNotices(ctx context.Context, after int64) ([]FleetBatch, error) {
	if _, _, err := s.Ready(ctx); err != nil || after < 0 {
		return nil, invalid
	}
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM krino.fleet_notices($1)", after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FleetBatch{}
	size := 0
	for rows.Next() {
		var batch FleetBatch
		var raw []byte
		if err := rows.Scan(&batch.Sequence, &batch.Recorded, &batch.Root, &batch.Job, &raw); err != nil {
			return nil, err
		}
		size += len(raw)
		if size > 4<<20 {
			break
		}
		if json.Unmarshal(raw, &batch.Alerts, json.RejectUnknownMembers(true)) != nil || len(batch.Alerts) == 0 {
			return nil, corrupt
		}
		out = append(out, batch)
	}
	return out, rows.Err()
}

type progressEvent struct {
	Index   *int      `json:"index"`
	Subject string    `json:"subject"`
	Action  string    `json:"action"`
	Owner   string    `json:"owner"`
	Due     string    `json:"due"`
	Until   string    `json:"until"`
	At      time.Time `json:"at"`
}

// Read a redacted projection. No review grants, authorizations or closure
// decisions are inferred from this operational summary.
func (s *Store) activity(ctx context.Context, p *report.Portfolio) ([]progressEvent, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM krino.fleet_progress($1)", p.Software.Job)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []progressEvent
	for rows.Next() {
		var raw []byte
		var e progressEvent
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &e) != nil || e.Index == nil || *e.Index < 0 || *e.Index >= len(p.Findings) || e.Subject != report.ReviewSubject(p.Findings[*e.Index]) || e.At.IsZero() {
			return nil, corrupt
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func nextDay(v string) (time.Time, error) {
	t, err := time.Parse(time.DateOnly, v)
	return t.AddDate(0, 0, 1), err
}

func project(plan FleetPlan, t FleetTarget, prev fleetRecord, p *report.Portfolio, events []progressEvent, now time.Time) (fleetRecord, []FleetAlert, error) {
	r := fleetRecord{FleetTarget: t, Job: prev.Job, Revision: prev.Revision}
	old := map[report.Identity]FleetTask{}
	tasks := map[report.Identity]FleetTask{}
	for _, f := range prev.Tasks {
		old[f.Identity] = f
		if p != nil {
			f.Missing = true
		}
		tasks[f.Identity] = f
	}
	var notices []FleetAlert
	notify := func(f FleetTask, kind, ref string) {
		notices = append(notices, FleetAlert{f.Identity, t.Workload, kind, f.Priority, f.Action, f.Owner, f.Due, ref})
	}
	if p != nil {
		r.Job = p.Software.Job
		if plan.research != nil {
			if now.Before(plan.research.Retrieved) || !now.Before(plan.research.Expires) {
				return r, nil, errResearchRequired
			}
			if r.Revision == "" {
				r.Revision = plan.research.Digest
			}
			p.AttachResearch(plan.research, now)
			p.ExplainAt(now)
		}
		for _, c := range p.Campaigns {
			for _, i := range c.Findings {
				f := p.Findings[i]
				v := FleetTask{Identity: f.Identity, Job: r.Job, Campaign: c.ID, Priority: f.Risk.Level, Action: c.Action, Held: len(c.Blocks) > 0, First: p.Captured, Owner: plan.Owners[t.App], State: "open"}
				level := v.Priority
				if level == "Reviewed" {
					level = "Review"
				}
				if plan.Hours[level] == 0 {
					return r, nil, invalid
				}
				prior, found := old[f.Identity]
				if found {
					v.First = prior.First
				}
				v.Due = v.First.Add(time.Hour * time.Duration(plan.Hours[level]))
				if found && prior.Due.Before(v.Due) {
					v.Due = prior.Due
				}
				if plan.research != nil {
					if _, ok := p.Research.Records[v.Advisory]; ok {
						r.Revision = plan.research.Digest
						v.Research = r.Revision
						if found && prior.Job == v.Job && slices.Index(priorities, v.Priority) < slices.Index(priorities, prior.Priority) {
							notify(v, "research_priority_changed", v.Research)
						}
					}
					if found && prior.Job == v.Job && slices.Index(priorities, prior.Priority) < slices.Index(priorities, v.Priority) {
						v.Priority = prior.Priority
						v.Held = true
					}
				}
				tasks[v.Identity] = v
			}
		}
		for _, e := range events {
			id := p.Findings[*e.Index].Identity
			v, ok := tasks[id]
			if !ok || v.Missing {
				return r, nil, corrupt
			}
			switch e.Action {
			case "assign":
				end, err := nextDay(e.Due)
				if err != nil || !labelOK(e.Owner) {
					return r, nil, corrupt
				}
				if end.Before(v.Due) {
					v.Due = end
				}
				v.Owner = e.Owner
			case "exception":
				if _, err := nextDay(e.Until); err != nil || e.At.IsZero() {
					return r, nil, corrupt
				}
				stamp := e.At.UTC()
				v.Requested = &stamp
				v.State = "exception"
				v.Until = e.Until
			case "grant":
				if _, err := nextDay(e.Until); err != nil {
					return r, nil, corrupt
				}
				v.State = "exception granted"
				v.Until = e.Until
			case "close":
				v.State = "human closure"
				v.Requested = nil
				v.Until = ""
			case "request", "approve", "reject", "decline", "evidence", "return", "reopen":
				v.Requested = nil
				v.State = e.Action
				v.Until = ""
			default:
				return r, nil, corrupt
			}
			tasks[id] = v
		}
		if plan.research != nil {
			hits, err := plan.research.InventoryMatches(p, now)
			if err != nil {
				return r, nil, err
			}
			for _, hit := range hits {
				prior, known := old[hit.Identity]
				v, ok := tasks[hit.Identity]
				if !ok || v.Missing {
					first := now.UTC()
					if known {
						first = prior.First
					}
					v = FleetTask{Identity: hit.Identity, Priority: hit.Priority, Action: "Check advisory applicability on the current artifact", Owner: plan.Owners[t.App], First: first, Job: r.Job, State: "inventory lead", Held: true}
					if known && slices.Index(priorities, prior.Priority) < slices.Index(priorities, v.Priority) {
						v.Priority = prior.Priority
					}
					v.Due = first.Add(time.Hour * time.Duration(plan.Hours[v.Priority]))
					if known && prior.Due.Before(v.Due) {
						v.Due = prior.Due
					}
				}
				v.Match = &hit.Assessment
				r.Revision = plan.research.Digest
				v.Research = r.Revision
				if prior.Match == nil || prior.Missing || *prior.Match != hit.Assessment {
					notify(v, "advisory_match", r.Revision)
				} else if prior.Priority != v.Priority && v.State == "inventory lead" {
					notify(v, "research_priority_changed", r.Revision)
				}
				tasks[hit.Identity] = v
			}
		}
		if r.Job != prev.Job {
			for _, n := range p.Software.Notices {
				v, ok := tasks[n.Identity]
				if !ok || v.Missing {
					continue
				}
				kind := n.Change
				if kind == "new_proposal" && (n.FixPath == "vendor_patch" || n.FixPath == "vendor_backport") {
					kind = "reported_patch"
				}
				notify(v, kind, n.Reference)
			}
		}
	}
	if len(tasks) > 4096 {
		return r, nil, invalid
	}
	for _, v := range tasks {
		r.Tasks = append(r.Tasks, v)
	}
	slices.SortFunc(r.Tasks, func(a, b FleetTask) int {
		return cmp.Or(cmp.Compare(a.Advisory, b.Advisory), cmp.Compare(a.Component, b.Component), cmp.Compare(a.Installed, b.Installed))
	})
	for i := range r.Tasks {
		v := &r.Tasks[i]
		prior := old[v.Identity]
		v.ExceptionSoon = false
		if v.Until != "" {
			until, err := nextDay(v.Until)
			if err != nil {
				return r, nil, corrupt
			}
			if now.Before(until) && v.State == "exception granted" && until.Sub(now) <= time.Duration(plan.Remind)*time.Hour {
				v.ExceptionSoon = true
				if !prior.ExceptionSoon || prior.Until != v.Until || prior.Owner != v.Owner || prior.Job != v.Job {
					notify(*v, "exception_expiring", "")
				}
			}
			if !now.Before(until) {
				requested := v.State == "exception" || v.State == "exception request expired"
				v.State = "exception expired"
				if requested {
					v.State = "exception request expired"
				}
				if prior.State != v.State || prior.Until != v.Until || prior.Job != v.Job {
					if requested {
						notify(*v, "request_expired", "")
					} else {
						notify(*v, "exception_expired", "")
					}
				}
			}
		}
		v.ExceptionReview = exceptionCheck(plan.Exceptions, *v, prior, p != nil)
		if v.ExceptionReview != "" && (prior.ExceptionReview != v.ExceptionReview || prior.Job != v.Job) {
			notify(*v, "exception_review", "")
		}
		v.Overdue = !now.Before(v.Due) && v.State != "human closure"
		v.DeadlineSoon = v.State != "human closure" && now.Before(v.Due) && v.Due.Sub(now) <= time.Duration(plan.Remind)*time.Hour
		if v.DeadlineSoon && (!prior.DeadlineSoon || !v.Due.Equal(prior.Due) || prior.Owner != v.Owner || prior.Job != v.Job) {
			notify(*v, "deadline_approaching", "")
		}
		if v.Overdue && !prior.Overdue {
			notify(*v, "deadline_missed", "")
		}
	}
	return r, notices, nil
}

type FleetEntry struct {
	FleetTarget
	Status  string      `json:"status"`
	Job     string      `json:"job,omitempty"`
	Expires *time.Time  `json:"expires,omitempty"`
	Tasks   []FleetTask `json:"tasks,omitempty"`
}
type FleetSummary struct {
	Research        string       `json:"research_sha256,omitempty"`
	ResearchExpires *time.Time   `json:"research_expires,omitempty"`
	Tenant          string       `json:"tenant"`
	At              time.Time    `json:"started"`
	Queued          int          `json:"queued"`
	Pending         int          `json:"pending"`
	Partial         int          `json:"partial"`
	Unavailable     int          `json:"unavailable"`
	NewAlerts       int          `json:"new_notices"`
	Outstanding     int          `json:"outstanding"`
	Overdue         int          `json:"overdue"`
	Urgent          int          `json:"urgent"`
	High            int          `json:"high"`
	HumanClosed     int          `json:"human_closed"`
	Historical      int          `json:"historical_only"`
	Entries         []FleetEntry `json:"inventories"`
}

func (s *Store) reconcile(ctx context.Context, plan FleetPlan, t FleetTarget, key SoftwareAuthority, write bool) (FleetEntry, int, error) {
	entry := FleetEntry{FleetTarget: t, Status: "unavailable"}
	var prev fleetRecord
	var seq int64
	var raw []byte
	err := s.db.QueryRowContext(ctx, "SELECT * FROM krino.fleet_previous($1)", t.Root).Scan(&seq, &raw)
	if err == nil {
		if json.Unmarshal(raw, &prev, json.RejectUnknownMembers(true)) != nil || prev.FleetTarget != t {
			return entry, 0, corrupt
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return entry, 0, err
	}
	if prev.Revision != "" && plan.research == nil {
		entry.Status = "research required"
		entry.Tasks = prev.Tasks
		return entry, 0, nil
	}
	if plan.research != nil && !time.Now().Before(plan.research.Expires) {
		return entry, 0, invalid
	}
	var events []progressEvent
	p, err := s.CurrentSoftware(ctx, t.Root, key)
	if err == nil {
		if len(p.Coverage) == 0 || p.Coverage[0].App != t.App {
			return entry, 0, invalid
		}
		events, err = s.activity(ctx, p)
		if err != nil {
			return entry, 0, err
		}
		entry.Status = "partial"
		entry.Job = p.Software.Job
		entry.Expires = &p.Software.Expires
		if plan.research != nil && plan.research.Expires.Before(*entry.Expires) {
			entry.Expires = &plan.research.Expires
		}
	} else {
		h, e := s.softwareHead(ctx, t.Root)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return entry, 0, e
		}
		switch h.state {
		case "queued", "running", "cancelled", "failed", "timed_out":
			entry.Status = h.state
		case "partial":
			a, e := key.decode(plan.Tenant, t.Root, h.body, h.signature)
			if e != nil || a.Application != t.App {
				return entry, 0, invalid
			}
			if time.Now().Before(a.Expires) {
				return entry, 0, corrupt
			}
			entry.Status = "expired"
		}
		if prev.Job == "" {
			return entry, 0, nil
		}
	}
	record, alerts, err := project(plan, t, prev, p, events, time.Now())
	if err != nil {
		return entry, 0, err
	}
	entry.Tasks = record.Tasks
	if !write {
		return entry, 0, nil
	}
	data, err := json.Marshal(record, json.Deterministic(true))
	if err != nil || len(data) > 4<<20 {
		return entry, 0, invalid
	}
	if bytes.Equal(data, raw) {
		return entry, 0, nil
	}
	var notices []byte
	if len(alerts) > 0 {
		notices, err = json.Marshal(alerts)
		if err != nil || len(notices) > 2<<20 {
			return entry, 0, invalid
		}
	}
	var ok bool
	if plan.research != nil {
		err = s.db.QueryRowContext(ctx, "SELECT krino.researched_fleet_record($1,$2,$3,$4,$5,$6,$7)", t.Root, seq, record.Job, data, notices, plan.research.Digest, plan.research.Signer).Scan(&ok)
	} else {
		err = s.db.QueryRowContext(ctx, "SELECT krino.fleet_record($1,$2,$3,$4,$5)", t.Root, seq, record.Job, data, notices).Scan(&ok)
	}
	if err != nil || !ok {
		return entry, 0, invalid
	}
	return entry, len(alerts), nil
}

func (s *Store) checkInbox(ctx context.Context, t FleetTarget, key SoftwareAuthority, inbox, tenant string) (SoftwareEvent, error) {
	prefix := filepath.Join(inbox, t.Root)
	body, err := Private(prefix+".json", 1<<20)
	if err != nil {
		return SoftwareEvent{}, err
	}
	sig, err := Private(prefix+".sig", 4096)
	if err != nil {
		return SoftwareEvent{}, err
	}
	a, err := key.decode(tenant, t.Root, body, sig)
	if err != nil || a.Application != t.App {
		return SoftwareEvent{}, invalid
	}
	return s.ApplySoftware(ctx, t.Root, key, body, sig)
}

// ResearchFleet rechecks the operator pin each cycle, before any target can
// enter the software watcher. A reader can replay only a manager-accepted head.
func (s *Store) ResearchFleet(ctx context.Context, plan FleetPlan, key SoftwareAuthority, inbox, dir string) (FleetSummary, error) {
	tenant, role, err := s.Ready(ctx)
	if err != nil || !plan.valid(tenant) || !filepath.IsAbs(dir) || role != "manager" && (role != "reader" || inbox != "") || inbox != "" && !filepath.IsAbs(inbox) {
		return FleetSummary{}, invalid
	}
	var cache ResearchCache
	index, _ := cache.Load(ctx, nil, dir, time.Now(), false)
	if index == nil || key.Pin == index.Signer || !s.acceptResearch(ctx, index, inbox != "") {
		return FleetSummary{}, errResearchRequired
	}
	plan.research = index
	return s.SoftwareFleet(ctx, plan, key, inbox)
}

var errResearchRequired = errors.New("approved fleet research unavailable, outdated or superseded")

// SoftwareFleet uses the same signed, bounded queue as software-watch. A
// missing inbox selects a read-only report. A failed target cannot suppress
// another target, and even an empty signed review remains partial.
func (s *Store) SoftwareFleet(ctx context.Context, plan FleetPlan, key SoftwareAuthority, inbox string) (FleetSummary, error) {
	if ctx.Err() != nil {
		return FleetSummary{}, ctx.Err()
	}
	tenant, role, err := s.Ready(ctx)
	write := inbox != ""
	if err != nil || !plan.valid(tenant) || role != "manager" && (write || role != "reader") || write && !filepath.IsAbs(inbox) {
		return FleetSummary{}, invalid
	}
	sum := FleetSummary{Tenant: tenant, At: time.Now().UTC()}
	if plan.research != nil {
		sum.Research = plan.research.Digest
		sum.ResearchExpires = &plan.research.Expires
	}
	count := 0
	for _, t := range plan.Targets {
		if ctx.Err() != nil {
			return FleetSummary{}, ctx.Err()
		}
		entry, n, e := s.reconcile(ctx, plan, t, key, write)
		sum.NewAlerts += n
		if e != nil {
			entry = FleetEntry{FleetTarget: t, Status: "unverified"}
		} else if write {
			event, e := s.checkInbox(ctx, t, key, inbox, tenant)
			if e != nil {
				entry.Status = "input rejected or unavailable"
			} else if event.Created {
				entry.Status = "submitted"
				entry.Job = event.Job
				entry.Expires = nil
			} else if event.Status == "partial" && event.Job != entry.Job {
				entry.Status = "awaiting reconciliation"
			}
		}
		count += len(entry.Tasks)
		if count > MaxFleetItems {
			return FleetSummary{}, invalid
		}
		sum.Entries = append(sum.Entries, entry)
	}
	asOf := time.Now()
	for i := range sum.Entries {
		entry := &sum.Entries[i]
		if entry.Status == "partial" && !asOf.Before(*entry.Expires) {
			entry.Status = "expired"
		}
		switch entry.Status {
		case "partial":
			sum.Partial++
		case "submitted":
			sum.Queued++
		case "queued", "running", "awaiting reconciliation":
			sum.Pending++
		default:
			sum.Unavailable++
		}
		for _, v := range entry.Tasks {
			if entry.Status != "partial" || v.Missing {
				sum.Historical++
			}
			if v.State == "human closure" {
				sum.HumanClosed++
				continue
			}
			sum.Outstanding++
			if v.Overdue {
				sum.Overdue++
			}
			if v.Priority == "Urgent" {
				sum.Urgent++
			}
			if v.Priority == "High" {
				sum.High++
			}
		}
	}
	return sum, ctx.Err()
}
