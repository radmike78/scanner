package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

// The assessment processor never signs supplied report content. Its disposable
// export key is distinct from all approval, feed and worker authorities.
type reportSigner struct {
	once    sync.Once
	private ed25519.PrivateKey
}

func (k *reportSigner) key() ed25519.PrivateKey {
	k.once.Do(func() { _, k.private, _ = ed25519.GenerateKey(rand.Reader) })
	return k.private
}

type seal struct {
	Key       []byte `json:"public_key"`
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}
type briefing struct {
	Revisions []platform.AcceptedRevision `json:"accepted_revisions,omitempty"`
	Schema    string                      `json:"schema"`
	At        time.Time                   `json:"as_of"`
	Scope     string                      `json:"scope"`
	Research  *researchBasis              `json:"research"`
	Jobs      []jobBrief                  `json:"jobs"`
}
type researchBasis struct {
	Digest    string                 `json:"sha256"`
	Retrieved time.Time              `json:"retrieved"`
	Expires   time.Time              `json:"expires"`
	KEV       *report.SignalRevision `json:"kev"`
	EPSS      *report.SignalRevision `json:"epss"`
}
type engineBrief struct {
	Name         string `json:"engine"`
	Status       string `json:"status"`
	Runs         int    `json:"runs"`
	Observations int    `json:"observations"`
	// Fingerprint opaque labels rather than exposing untrusted scanner strings.
	Basis string `json:"basis_sha256"`
}
type jobBrief struct {
	ReviewJob      string                    `json:"inventory_review,omitempty"`
	Approval       string                    `json:"inventory_approval_sha256,omitempty"`
	Until          *time.Time                `json:"inventory_expires,omitempty"`
	Matched        int                       `json:"matched_instances"`
	Listed         int                       `json:"listed_instances"`
	Scored         int                       `json:"scored_instances"`
	InventoryLeads *int                      `json:"inventory_leads"`
	Recheck        []string                  `json:"changed_advisories"`
	Job            string                    `json:"job"`
	Snapshot       string                    `json:"snapshot_sha256"`
	Captured       *time.Time                `json:"captured"`
	State          string                    `json:"state"`
	Origin         string                    `json:"origin"`
	Coverage       string                    `json:"coverage"`
	Instances      *int                      `json:"reported_instances"`
	Disagreements  int                       `json:"disagreements"`
	Urgent         int                       `json:"urgent"`
	Exploitation   int                       `json:"exploitation_reported"`
	Conflicts      int                       `json:"conflicts"`
	Engines        []engineBrief             `json:"engines"`
	Checks         map[string]map[string]int `json:"checks"`
	Tasks          int                       `json:"tasks"`
	Held           int                       `json:"held"`
	Exceptions     int                       `json:"exceptions"`
	Overdue        int                       `json:"overdue"`
	Closed         int                       `json:"review_closed"`
	Recurred       int                       `json:"recurred"`
}

func (j *jobBrief) observe(p *report.Portfolio, offline bool) {
	j.Snapshot = p.Digest
	j.Disagreements = p.Overlap.Disagreements
	j.Conflicts = p.Totals.Conflicts
	for _, f := range p.Findings {
		if f.Risk.Level == "Urgent" {
			j.Urgent++
		}
		if f.Intelligence.Wild {
			j.Exploitation++
		}
	}
	if p.Practices != nil {
		j.Checks = make(map[string]map[string]int)
		for _, r := range p.Practices.Results {
			kind := r.Technology
			if !slices.Contains([]string{"ai", "kubernetes", "container", "host", "vm", "software_artifact", "application", "ai_workload"}, kind) {
				kind = "other"
			}
			if j.Checks[kind] == nil {
				j.Checks[kind] = make(map[string]int)
			}
			j.Checks[kind][r.Status]++
		}
	}
	complete := !offline && j.State == "complete" && len(p.Coverage) > 0 && p.Totals.Gaps == 0
	selected := false
	type runKey struct{ engine, status, basis string }
	counts := make(map[runKey]int)
	for _, r := range p.Coverage {
		if r.Status != "complete" {
			complete = false
		}
		if r.Status != "not_selected" {
			selected = true
		}
		name := r.Engine
		if !slices.Contains([]string{"krino", "trivy", "clair", "grype"}, name) {
			name = "other"
		}
		label, _ := json.Marshal([4]string{r.Engine, r.Version, r.Feed, r.Lineage})
		k := runKey{name, r.Status, fmt.Sprintf("%x", sha256.Sum256(label))}
		i, ok := counts[k]
		if !ok {
			i = len(j.Engines)
			counts[k] = i
			j.Engines = append(j.Engines, engineBrief{Name: name, Status: k.status, Basis: k.basis})
		}
		j.Engines[i].Runs++
		j.Engines[i].Observations += r.Observations
	}
	j.Coverage = "incomplete"
	if complete {
		j.Coverage = "reported"
	}
	if !selected {
		j.Coverage = "inventory"
	}
	if p.Totals.Instances > 0 || complete {
		j.Instances = &p.Totals.Instances
	}
}
func (j *jobBrief) task(row console.CampaignRow) {
	j.Tasks++
	if row.Held {
		j.Held++
	}
	if row.Overdue {
		j.Overdue++
	}
	if row.State == "exception" {
		j.Exceptions++
	}
	if row.State == "close" {
		j.Closed++
	}
	if row.Recurrence {
		j.Recurred++
	}
}

func selection(input io.Reader, history []entry) ([]entry, bool) {
	var v struct {
		Jobs []string `json:"jobs"`
	}
	data, err := io.ReadAll(io.LimitReader(input, 4097))
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &v, json.RejectUnknownMembers(true)) != nil || len(v.Jobs) == 0 || len(v.Jobs) > maxJobs {
		return nil, false
	}
	index := make(map[string]entry)
	for _, j := range history {
		index[j.ID] = j
	}
	jobs := make([]entry, 0, len(v.Jobs))
	for _, id := range v.Jobs {
		j, ok := index[id]
		if !jobID.MatchString(id) || !ok {
			return nil, false
		}
		delete(index, id)
		jobs = append(jobs, j)
	}
	return jobs, true
}
func (s *localService) exportAccess(w http.ResponseWriter, r *http.Request) ed25519.PrivateKey {
	w.Header().Set("Cache-Control", "no-store")
	if !console.LocalReviewer(r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key")) {
		http.Error(w, "Evaluation login required", 403)
		return nil
	}
	key := s.exports.key()
	if key == nil {
		http.Error(w, "Report signing unavailable", 503)
	}
	return key
}
func (s *localService) briefingKey(w http.ResponseWriter, r *http.Request) {
	if key := s.exportAccess(w, r); key != nil {
		send(w, 200, map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256(key.Public().(ed25519.PublicKey)))})
	}
}
func (s *localService) briefing(w http.ResponseWriter, r *http.Request) {
	key := s.exportAccess(w, r)
	if key == nil {
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Another report is loading", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	history, err := s.history(ctx)
	if err != nil || len(history) > maxJobs {
		http.Error(w, "History unavailable", 503)
		return
	}
	jobs, ok := selection(r.Body, history)
	if !ok {
		http.Error(w, "Selection changed. Refresh History and select saved jobs.", 400)
		return
	}
	now := time.Now().UTC()
	index, _ := s.research.Load(ctx, s.db, s.contextRoot, now, true)
	out := briefing{Schema: "krino.local-briefing/v1", At: now, Scope: "Selected local jobs. Counts are per capture and can overlap. Unreported results are unknown. Decisions are not verified fixes."}
	if index != nil {
		history, err := s.db.AcceptedRevisions(ctx, index.Digest)
		if err != nil {
			http.Error(w, "Cannot verify accepted research history. Refresh and retry.", 409)
			return
		}
		out.Revisions = history
		out.Research = &researchBasis{index.Digest, index.Retrieved, index.Expires, index.KEV, index.EPSS}
	}
	var desk console.LocalCampaigns
	var changes []platform.ResearchTransition
	if index != nil {
		changes = platform.RevisionChanges(out.Revisions, now)
	}
	positions := make(map[string]int)
	for _, job := range jobs {
		j := jobBrief{Job: job.ID, Captured: job.Captured, State: job.State, Origin: origin(job.Revision), Coverage: "unavailable"}
		if job.Captured != nil {
			backend, e := s.reviews.Reviews(ctx, job.ID)
			if e != nil {
				http.Error(w, "Review ledger unavailable", 503)
				return
			}
			offline := job.Revision == platform.SavedRevision(policy("offline-packages"))
			p, e := desk.ReplayAssessment(ctx, backend, job.ID, j.Origin, now, index, offline)
			// PostgreSQL rounds the history timestamp to microseconds.
			// Sign the exact time from the digest-checked snapshot.
			if e != nil || p.Captured.Sub(*job.Captured).Abs() > time.Microsecond/2 {
				http.Error(w, "Cannot verify the selected assessment and decisions", 409)
				return
			}
			j.Captured = &p.Captured
			j.observe(p, offline)
			s.enrich(ctx, &j, p, index, changes, now)
			if len(j.Engines) > 256 {
				http.Error(w, "Too many engine versions. Use the individual assessment.", 413)
				return
			}
		}
		positions[j.Job] = len(out.Jobs)
		out.Jobs = append(out.Jobs, j)
	}
	for _, row := range desk.Rows() {
		out.Jobs[positions[row.Job]].task(row)
	}
	if index != nil {
		active, _ := s.research.Load(ctx, s.db, s.contextRoot, time.Now().UTC(), false)
		if active == nil || active.Digest != index.Digest {
			http.Error(w, "Intelligence changed. Refresh the report.", 409)
			return
		}
	}
	for _, j := range out.Jobs {
		if j.Until != nil && !time.Now().Before(*j.Until) {
			http.Error(w, "Software review expired. Refresh the report.", 409)
			return
		}
	}
	data, err := json.Marshal(out, json.Deterministic(true))
	if err != nil || len(data) > 2<<20 || ctx.Err() != nil {
		http.Error(w, "Select fewer assessments and retry", 413)
		return
	}
	send(w, 200, seal{key.Public().(ed25519.PublicKey), data, ed25519.Sign(key, data)})
}

// Revisit previously stored inventories without transferring the image or
// changing the original report. A match is a lead, never an extra engine.
func (s *localService) enrich(ctx context.Context, j *jobBrief, p *report.Portfolio, index *report.Research, changes []platform.ResearchTransition, now time.Time) {
	if index == nil || now.Before(index.Retrieved) || !now.Before(index.Expires) {
		return
	}
	observed := make(map[string]bool)
	for _, f := range p.Findings {
		observed[f.Advisory] = true
		r, ok := index.Records[f.Advisory]
		if !ok {
			continue
		}
		j.Matched++
		if index.KEV != nil && r.Listed {
			j.Listed++
		}
		if index.EPSS != nil && r.Score != nil {
			j.Scored++
		}
	}
	var hits []report.InventoryMatch
	var err error
	eligible := false
	if j.Origin == "Native · OCI inventory" && len(p.Inventories) == 1 {
		hits, err = index.ArchiveMatches(p, now)
		eligible = err == nil
	} else if reviewed := s.signedInventory(ctx, j.Job, p); reviewed != nil {
		hits, err = index.InventoryMatches(reviewed, now)
		if err == nil {
			eligible = true
			j.ReviewJob = reviewed.Software.Job
			j.Approval = reviewed.Software.Approval
			j.Until = &reviewed.Software.Expires
		}
	}
	if eligible {
		n := len(hits)
		j.InventoryLeads = &n
		for _, h := range hits {
			observed[h.Advisory] = true
		}
	}
	changed := make(map[string]bool)
	for _, transition := range changes {
		if !transition.Retrieved.After(p.Captured) {
			continue
		}
		for _, id := range transition.Reassess {
			if observed[id] && !changed[id] {
				j.Recheck = append(j.Recheck, id)
				changed[id] = true
			}
		}
	}
	slices.Sort(j.Recheck)
}

func (s *localService) researchStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !console.LocalReviewer(r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key")) {
		http.Error(w, "Evaluation login required", 403)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Report processor busy", 429)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	index, notice := s.research.Load(ctx, s.db, s.contextRoot, time.Now().UTC(), true)
	if index == nil {
		send(w, 200, map[string]string{"notice": notice})
		return
	}
	history, err := s.db.AcceptedRevisions(ctx, index.Digest)
	if err != nil {
		http.Error(w, "Research history changed. Refresh and retry.", 409)
		return
	}
	send(w, 200, map[string]any{"accepted_revisions": history, "active": researchBasis{index.Digest, index.Retrieved, index.Expires, index.KEV, index.EPSS}, "count": len(index.Records), "transitions": platform.RevisionChanges(history, time.Now().UTC())})
}
