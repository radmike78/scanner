package main

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"os"
	"sort"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/kube"
)

type runtimeWindow struct {
	From    time.Time `json:"from"`
	Through time.Time `json:"through"`
	Samples int       `json:"samples"`
}

type runtimeRequest struct {
	Trend      *runtimeWindow `json:"trend,omitzero"`
	Repository string         `json:"repository,omitzero"`
	Action     string         `json:"action,omitzero"`
	Identity   string         `json:"identity,omitzero"`
	Proposal   string         `json:"proposal,omitzero"`
	Decision   string         `json:"decision,omitzero"`
	Confirm    bool           `json:"confirm,omitzero"`
	Cluster    string         `json:"cluster"`
	Data       []byte         `json:"data"`
	SHA256     string         `json:"sha256"`
	Authorized bool           `json:"authorized"`
}

// A reference to an existing registry observation, never a workload claim.
// Return each linked report once even if the digest is present on many pods.
type runtimeReport struct {
	Link      string     `json:"link"`
	Job       string     `json:"job"`
	Snapshot  string     `json:"snapshot"`
	Registry  string     `json:"registry"`
	Origin    string     `json:"origin"`
	Platform  string     `json:"platform"`
	Example   bool       `json:"example"`
	Engines   []string   `json:"engines"`
	Complete  int        `json:"complete"`
	CVEs      []string   `json:"cves"`
	Instances int        `json:"instances"`
	Disputes  int        `json:"disputes"`
	Captured  time.Time  `json:"captured"`
	Due       time.Time  `json:"due"`
	Expires   *time.Time `json:"approval_expires,omitempty"`
}

type runtimeReview struct {
	Policy   []kube.PolicyObservation `json:"policy,omitzero"`
	History  []kube.RuntimeSample     `json:"history,omitzero"`
	Saved    bool                     `json:"saved,omitzero"`
	Until    time.Time                `json:"until,omitzero"`
	Delta    *kube.RuntimeDelta       `json:"delta,omitzero"`
	Reader   *kube.ReaderScope        `json:"reader,omitzero"`
	Captured *time.Time               `json:"captured,omitzero"`
	Omitted  []string                 `json:"omitted,omitzero"`
	Record   *kube.ReaderRecord       `json:"record,omitzero"`
	kube.ExportInventory
	Reviewed time.Time                `json:"reviewed"`
	Matches  [][]string               `json:"matches"`
	Reports  map[string]runtimeReport `json:"reports"`
}

func references(x kube.ExportInventory, images []*imageRecord, now time.Time) runtimeReview {
	out := runtimeReview{ExportInventory: x, Reviewed: now, Matches: make([][]string, len(x.Rows)), Reports: map[string]runtimeReport{}}
	byImage := map[string][]int{}
	for i, row := range x.Rows {
		if row.State == "running" && !row.Conflict && row.Repository != "" && row.Digest != "" {
			key := row.Repository + "@" + row.Digest
			byImage[key] = append(byImage[key], i)
		}
	}
	for _, r := range images {
		if r.Inventory || r.Conflict || !jobID.MatchString(r.Job) || len(r.Engines) == 0 {
			continue
		}
		seen := map[int]bool{}
		for _, l := range r.Links {
			if !l.Current || !l.Due.After(now) || !jobID.MatchString(l.ID) || l.Job != r.Job || l.Image.Digest != r.Manifest || l.Image.Platform == "" ||
				r.Platform != "" && r.Platform != l.Image.Platform || l.Profile != r.Profile || l.Snapshot != r.Snapshot {
				continue
			}
			for _, i := range byImage[l.Authority+"/"+l.Repository+"@"+r.Manifest] {
				row := x.Rows[i]
				if seen[i] || row.Platform != "" && row.Platform != l.Image.Platform || row.Declared != "" && row.Declared != row.Digest && row.Declared != l.Image.Index {
					continue
				}
				seen[i] = true
				out.Reports[l.ID] = runtimeReport{Link: l.ID, Job: r.Job, Snapshot: r.Snapshot, Registry: l.Registry, Origin: r.Origin,
					Platform: l.Image.Platform, Example: r.Example, Engines: r.Engines, Complete: r.Complete, CVEs: r.CVEs, Instances: r.Instances,
					Disputes: r.Disputes, Captured: r.Captured, Due: l.Due, Expires: r.Expires}
				out.Matches[i] = append(out.Matches[i], l.ID)
			}
		}
	}
	for _, ids := range out.Matches {
		sort.SliceStable(ids, func(i, j int) bool { return out.Reports[ids[i]].Captured.After(out.Reports[ids[j]].Captured) })
	}
	return out
}

func (s *localService) clusterInventory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	role := r.Header.Get("X-Local-Role")
	if role != "analyst" || !console.LocalReviewer(role, r.Header.Get("X-Local-Key")) {
		http.Error(w, "Analyst session required", 403)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Workspace busy", 429)
		return
	}
	var req runtimeRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil || json.Unmarshal(body, &req, json.RejectUnknownMembers(true)) != nil || !req.Authorized || req.Action != "trend" && req.Trend != nil || req.Action != "ownership" && req.Repository != "" || req.Action == "" && (req.Identity != "" || req.Proposal != "" || req.Decision != "" || req.Confirm) {
		http.Error(w, "Provide one authorized inventory export.", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var live *kube.ReaderSnapshot
	var signed kube.ReaderRecord
	var until time.Time
	if req.Action != "" {
		query, ok := req.query()
		if !ok {
			http.Error(w, "Check the selected cluster or approved canary.", 400)
			return
		}
		reply, record, e := kube.RequestRuntime(ctx, "/clusters/worker.sock", os.Getenv("KRINO_CLUSTER_PIN"), query)
		if e != nil {
			http.Error(w, "Cluster relay unavailable. Check the operator channel and fingerprint. After a trial request, check status before retrying.", 503)
			return
		}
		if reply.Failure != "" {
			if query.Action == "ownership" {
				http.Error(w, "No current GitOps attestation for this repository, commit, path and source. Check the approved operator record.", 409)
				return
			}
			switch reply.Failure {
			case "busy":
				http.Error(w, "Collection in progress. Try again shortly.", 429)
			case "storage":
				http.Error(w, "Could not persist the observation. Check the reader archive.", 503)
			case "missing":
				http.Error(w, "No usable saved observation. Refresh this reader or check the latest collection status.", 409)
			case "collection":
				http.Error(w, "No usable snapshot. Check read access, TLS, credentials, Pod status and collection limits.", 502)
			default:
				http.Error(w, "Scope changed, not authorized or already used. Check the approved reader or disposable canary.", 409)
			}
			return
		}
		if query.Action == "ownership" {
			if reply.Ownership == nil {
				http.Error(w, "Missing ownership attestation.", 409)
				return
			}
			send(w, 200, map[string]any{"ownership": reply.Ownership, "record": record})
			return
		}
		if query.Action == "catalog" {
			send(w, 200, map[string]any{"scopes": reply.Scopes, "schedule": reply.Schedule})
			return
		}
		if query.Action != "refresh" && query.Action != "saved" {
			state := reply.Trial
			if state == nil || state.Proposal != query.Alias || (req.Decision != "" && state.Decision != req.Decision) {
				http.Error(w, "Wrong canary or decision.", 409)
				return
			}
			if len(state.Receipt) > 0 {
				verified, err := kube.VerifyRollout(state.Receipt, state.Recorder)
				if err != nil || verified.ProposalSHA256 != state.Proposal || verified.DecisionSHA256 != state.Decision || verified.State != state.State || verified.Tenant != "local" {
					http.Error(w, "Canary receipt verification failed.", 409)
					return
				}
			}
			send(w, 200, map[string]any{"trial": state, "record": record})
			return
		}
		live, signed = reply.Snapshot, record
		if live == nil {
			http.Error(w, "Missing signed observation.", 409)
			return
		}
		until = reply.Until
		if req.Action == "trend" {
			counts, ok := req.trendCounts(live, until, time.Now().UTC())
			if !ok {
				http.Error(w, "Saved observations changed or expired. Open the latest saved inventory and select the range again.", 409)
				return
			}
			send(w, 200, counts)
			return
		}
	}
	var x kube.ExportInventory
	if live != nil {
		x, err = live.Review()
	} else {
		x, err = kube.ReviewInventory(req.Cluster, req.Data)
	}
	if err != nil || live == nil && x.SHA256 != req.SHA256 {
		http.Error(w, "Check the cluster alias, file fingerprint and Kubernetes object identities. Use a sanitized v1 Pod, PodList or supported List.", 422)
		return
	}
	images, status, problem := s.reviewImages(ctx)
	if problem != "" {
		http.Error(w, problem, status)
		return
	}
	result := references(x, images, time.Now().UTC())
	if live != nil {
		result.Reader = &live.Scope
		result.Saved = req.Action == "saved"
		result.Policy, result.History = live.Policy, live.History
		result.Delta = live.Delta
		result.Until = until
		result.Captured = &live.Captured
		result.Omitted = live.Omitted
		result.Record = &signed
	}
	b, err := json.Marshal(result)
	if err != nil || len(b) > 4<<20 {
		http.Error(w, "Narrow the inventory to fewer workloads.", 413)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err = w.Write(b); err != nil {
		return
	}
}

func (req runtimeRequest) query() (kube.ReaderQuery, bool) {
	if len(req.Data) > 0 || req.SHA256 != "" || !req.Authorized || req.Action != "trend" && req.Trend != nil || req.Action != "ownership" && req.Repository != "" {
		return kube.ReaderQuery{}, false
	}
	alias, identity := req.Cluster, req.Identity
	switch req.Action {
	case "ownership":
		if alias != "" || req.Confirm || req.Decision != "" || req.Proposal != "" || len(req.Repository) == 0 || len(req.Repository) > 63 || len(identity) != 64 {
			return kube.ReaderQuery{}, false
		}
		alias = req.Repository
	case "trend":
		if !req.Confirm || req.Decision != "" || req.Proposal != "" || alias == "" || len(alias) > 63 || len(identity) != 64 || !req.Trend.valid() {
			return kube.ReaderQuery{}, false
		}
		// Export reopens the signed checkpoint with a fresh challenge. This action
		// cannot trigger a cluster collection or use browser-supplied sample data.
		return kube.FreshQuery("saved", alias, identity), true
	case "catalog", "refresh", "saved":
		if req.Confirm || req.Decision != "" || req.Proposal != "" || req.Action == "catalog" && (alias != "" || identity != "") || req.Action != "catalog" && (alias == "" || len(alias) > 63 || len(identity) != 64) {
			return kube.ReaderQuery{}, false
		}
	case "trial", "dispatch", "abort":
		if alias != "" || identity != "" || len(req.Proposal) != 64 || req.Action != "trial" && (!req.Confirm || len(req.Decision) != 64) || req.Action == "trial" && (req.Confirm || req.Decision != "" && len(req.Decision) != 64) {
			return kube.ReaderQuery{}, false
		}
		alias, identity = req.Proposal, req.Decision
	default:
		return kube.ReaderQuery{}, false
	}
	return kube.FreshQuery(req.Action, alias, identity), true
}

func (w *runtimeWindow) valid() bool {
	return w != nil && w.Samples >= 2 && w.Samples <= 13 && !w.From.IsZero() && w.From.Before(w.Through)
}

// Keep export fields independent of the signed record and RuntimeSample,
// which contain identifying values, inventory digests and private metadata.
type runtimeCounts struct {
	Captured   time.Time `json:"captured"`
	Running    int       `json:"running"`
	Unresolved int       `json:"unresolved"`
	Policies   int       `json:"policies"`
	Drift      int       `json:"drift"`
	Unknown    int       `json:"unknown"`
	Omitted    int       `json:"omitted"`
}

func (req runtimeRequest) trendCounts(s *kube.ReaderSnapshot, until, now time.Time) ([]runtimeCounts, bool) {
	w := req.Trend
	if req.Action != "trend" || !req.Confirm || !req.Authorized || !w.valid() || s == nil ||
		s.Scope.Alias != req.Cluster || s.Scope.Identity != req.Identity || s.Captured.After(now) || !s.Captured.Equal(w.Through) ||
		len(s.History) < w.Samples-1 || !s.History[w.Samples-2].Captured.Equal(w.From) {
		return nil, false
	}
	// Every retained observation expires at its own capture time plus the
	// checkpoint's retention period. A range cannot shrink silently in transit.
	ttl := until.Sub(s.Captured)
	if ttl < 5*time.Minute || ttl > 7*24*time.Hour || !w.From.Add(ttl).After(now) {
		return nil, false
	}
	current, err := s.CurrentSample()
	if err != nil {
		return nil, false
	}
	rows := make([]runtimeCounts, 0, w.Samples)
	add := func(h kube.RuntimeSample) {
		rows = append(rows, runtimeCounts{Captured: h.Captured.UTC(), Running: h.Running, Unresolved: h.Unresolved, Policies: s.Scope.PolicyCount, Drift: h.Drift, Unknown: h.Unknown, Omitted: h.Omitted})
	}
	for i := w.Samples - 2; i >= 0; i-- {
		add(s.History[i])
	}
	add(current)
	return rows, true
}
