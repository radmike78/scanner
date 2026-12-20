package main

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/kube"
)

type runtimeRequest struct {
	Cluster    string `json:"cluster"`
	Data       []byte `json:"data"`
	SHA256     string `json:"sha256"`
	Authorized bool   `json:"authorized"`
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
	if err != nil || json.Unmarshal(body, &req, json.RejectUnknownMembers(true)) != nil || !req.Authorized {
		http.Error(w, "Provide one authorized inventory export.", 400)
		return
	}
	x, err := kube.ReviewInventory(req.Cluster, req.Data)
	if err != nil || x.SHA256 != req.SHA256 {
		http.Error(w, "Check the cluster alias, file fingerprint and Kubernetes object identities. Use a sanitized v1 Pod, PodList or supported List.", 422)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	images, status, problem := s.reviewImages(ctx)
	if problem != "" {
		http.Error(w, problem, status)
		return
	}
	result := references(x, images, time.Now().UTC())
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
