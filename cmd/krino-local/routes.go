package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/radmike78/scanner/internal/apptrial"
	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

var jobID = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

const maxJobs = 48

type localService struct {
	exports     reportSigner
	audit       auditSession
	research    platform.ResearchCache
	contextRoot string
	sampling    sampler
	db, reviews *platform.Store
	submit      chan struct{}
	pages       chan struct{}
}

func routes(manager, reviews *platform.Store) http.Handler {
	return routesAt(manager, reviews, "/peer/context")
}
func routesAt(manager, reviews *platform.Store, root string) http.Handler {
	return routesWithAudit(manager, reviews, root, imageaudit.Socket)
}
func routesWithAudit(manager, reviews *platform.Store, root, socket string) http.Handler {
	s := localService{audit: auditSession{socket: socket, status: manager.Scans}, contextRoot: root, db: manager, reviews: reviews, submit: make(chan struct{}, 1), pages: make(chan struct{}, 2)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /local/health", func(w http.ResponseWriter, r *http.Request) {
		tenant, role, err := manager.Ready(r.Context())
		if err != nil || role != "manager" || tenant != "local" {
			http.Error(w, "Storage unavailable", 503)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /local/jobs", s.jobs)
	mux.HandleFunc("POST /local/briefing", s.briefing)
	mux.HandleFunc("GET /local/briefing-key", s.briefingKey)
	mux.HandleFunc("GET /local/research-status", s.researchStatus)
	mux.HandleFunc("GET /local/scan-rules", s.scanRules)
	mux.HandleFunc("POST /local/scan-rules", s.scanRules)
	mux.HandleFunc("POST /local/scan-rules/{id}", s.scanRules)
	mux.HandleFunc("POST /internal/scan-clock", s.scanRules)
	mux.HandleFunc("GET /local/scan-queue", s.auditRoute)
	mux.HandleFunc("POST /local/scan-queue", s.auditRoute)
	mux.HandleFunc("GET /local/image-audit", s.auditRoute)
	mux.HandleFunc("POST /local/image-audit", s.auditRoute)
	mux.HandleFunc("GET /local/image-audit/{id}", s.auditRoute)
	mux.HandleFunc("POST /local/image-audit/{id}", s.auditRoute)
	mux.HandleFunc("GET /local/profiles", s.preferences)
	mux.HandleFunc("POST /local/profiles", s.preferences)
	mux.HandleFunc("POST /local/registry-policy", registryPolicy)
	mux.HandleFunc("GET /local/registries", s.registries)
	mux.HandleFunc("GET /local/image-history", s.imageHistory)
	mux.HandleFunc("GET /local/inventory-review/{job}", s.inventoryReview)
	mux.HandleFunc("GET /local/engine-review/{job}", s.engineReview)
	mux.HandleFunc("POST /local/image-history", s.bindImage)
	mux.HandleFunc("GET /local/linked/{link}/{job}/{file}", s.linked(s.show))
	mux.HandleFunc("POST /local/linked/{link}/{job}/decision", s.linked(s.decision))
	mux.HandleFunc("GET /local/registries/{id}", s.registries)
	mux.HandleFunc("GET /local/registry-pair/{id}", s.registries)
	mux.HandleFunc("GET /local/campaigns", s.campaigns)
	mux.HandleFunc("POST /local/submit", s.enqueue)
	mux.HandleFunc("POST /local/kube-inventory", s.clusterInventory)
	mux.HandleFunc("POST /local/project", s.project)
	mux.HandleFunc("/local/exercise", exerciseRoute(apptrial.Socket))
	mux.HandleFunc("POST /local/native", s.enqueue)
	mux.HandleFunc("/local/build", s.buildGate())
	mux.HandleFunc("POST /local/lab-review", reviewLab)
	mux.HandleFunc("GET /local/system", s.system)
	mux.HandleFunc("POST /local/cancel/{job}", s.cancel)
	mux.HandleFunc("POST /local/report/{job}/decision", s.decision)
	mux.HandleFunc("GET /local/report/{job}/{file}", s.show)
	mux.HandleFunc("GET /local/compare/{previous}/{job}/{file}", s.show)
	return mux
}

func send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return
	}
}

type entry struct {
	Manifest  string     `json:"manifest,omitempty"`
	Profile   string     `json:"profile_id,omitempty"`
	Kinds     []string   `json:"kinds,omitempty"`
	Revision  string     `json:"revision"`
	Origin    string     `json:"origin"`
	ID        string     `json:"id"`
	State     string     `json:"state"`
	Created   time.Time  `json:"created"`
	Captured  *time.Time `json:"captured"`
	Gaps      *int       `json:"gaps"`
	Instances *int       `json:"instances"`
	Scope     string     `json:"scope"`
	Label     string     `json:"label"`
}

func (s *localService) history(ctx context.Context) ([]entry, error) {
	raw, err := s.db.List(ctx, "history", "", 0)
	if err != nil {
		return nil, err
	}
	var jobs []entry
	err = json.Unmarshal(raw, &jobs)
	return jobs, err
}
func (s *localService) jobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.history(r.Context())
	if err != nil {
		http.Error(w, "History unavailable", 503)
		return
	}
	for i, j := range jobs {
		jobs[i].Origin = origin(j.Revision)
		if j.Captured == nil {
			continue
		}
		inventory, e := s.db.List(r.Context(), "inventory", j.ID, 0)
		var items []struct {
			Application string
			Asset       string
			Kind        string
		}
		if e != nil || json.Unmarshal(inventory, &items) != nil || len(items) == 0 {
			http.Error(w, "Inventory unavailable", 503)
			return
		}
		seen := make(map[string]bool)
		for _, item := range items {
			if !seen[item.Kind] {
				jobs[i].Kinds = append(jobs[i].Kinds, item.Kind)
				seen[item.Kind] = true
			}
		}
		jobs[i].Scope = fmt.Sprintf("%x", sha256.Sum256(inventory))
		id := items[0].Asset
		if len(id) == 71 && id[:7] == "sha256:" {
			if len(items) == 1 && items[0].Kind == "container" && imageaudit.Pin.MatchString(id[7:]) && r.Header.Get("X-Local-Role") == "analyst" {
				jobs[i].Manifest = id
			}
			id = id[:19] + "…"
		}
		jobs[i].Label = items[0].Application + " · " + id
		if len(items) > 1 {
			jobs[i].Label += " + more"
		}
	}
	send(w, 200, map[string]any{"sampling": s.sampling.status(), "jobs": jobs, "limit": maxJobs, "role": r.Header.Get("X-Local-Role")})
}

func (s *localService) enqueue(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Local-Role") != "analyst" {
		http.Error(w, "Analyst key required", 403)
		return
	}
	select {
	case s.submit <- struct{}{}:
		defer func() { <-s.submit }()
	default:
		http.Error(w, "Another assessment is being prepared. Refresh history and retry.", 429)
		return
	}
	jobs, err := s.history(r.Context())
	if err != nil {
		http.Error(w, "Storage unavailable", 503)
		return
	}
	pending, e := s.db.PendingScans(r.Context())
	if e != nil || len(jobs)+pending >= maxJobs {
		http.Error(w, "Evaluation capacity reached. Export reports before resetting the evaluation.", 409)
		return
	}
	if r.URL.Path == "/local/native" {
		s.native(w, r)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 6<<20))
	if err != nil {
		http.Error(w, "File too large", 413)
		return
	}
	var ref struct {
		ID string `json:"profile_id"`
	}
	var profiles []platform.Profile
	if json.Unmarshal(data, &ref) == nil && ref.ID != "" {
		profiles, err = s.db.Profiles(r.Context())
		if err != nil {
			http.Error(w, "Profiles unavailable", 503)
			return
		}
	}
	req, err := prepareWithProfiles(data, time.Now().UTC(), profiles)
	if err != nil {
		http.Error(w, "Cannot validate this export. Check the format, target, capture time and evaluation limits. For OCI archives verify the manifest, platform and expanded size. Nothing was queued.", 422)
		return
	}
	if r.Context().Err() != nil {
		return
	}
	receipt, err := s.db.Submit(r.Context(), req)
	if err != nil {
		http.Error(w, "Submission unconfirmed. Refresh history before retrying.", 503)
		return
	}
	send(w, 202, receipt)
}

func (s *localService) cancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("job")
	if r.Header.Get("X-Local-Role") != "analyst" || !jobID.MatchString(id) {
		http.Error(w, "Invalid cancellation", 403)
		return
	}
	if s.sampling.cancel(id) {
		w.WriteHeader(204)
		return
	}
	ok, err := s.db.Cancel(r.Context(), id)
	if err != nil || !ok {
		http.Error(w, "Job no longer cancellable. Refresh history.", 409)
		return
	}
	w.WriteHeader(204)
}

func (s *localService) decision(w http.ResponseWriter, r *http.Request) {
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Workspace busy", 429)
		return
	}
	id := r.PathValue("job")
	if !jobID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || len(body) == 0 {
		http.Error(w, "Invalid decision", 400)
		return
	}
	backend, err := s.reviews.Reviews(r.Context(), id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	_, event, err := console.LocalReview(r.Context(), backend, r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key"), body)
	if err != nil {
		http.Error(w, "Decision unavailable. Reload this assessment.", 409)
		return
	}
	send(w, 200, event)
}

var types = map[string]string{"assessment.html": "text/html; charset=utf-8", "assessment.xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "assessment.csv": "text/csv", "assessment.json": "application/json", "assessment.sarif": "application/sarif+json", "snapshot.json": "application/json", "history.json": "application/json", "source.json": "application/json", "view": "text/html; charset=utf-8"}

func sameScope(a, b *report.Portfolio) bool {
	type asset struct{ app, id, kind, engine string }
	scope := map[asset]bool{}
	for _, c := range a.Coverage {
		scope[asset{c.App, c.Asset, c.Kind, c.Engine}] = true
	}
	if len(scope) != len(b.Coverage) {
		return false
	}
	for _, c := range b.Coverage {
		if !scope[asset{c.App, c.Asset, c.Kind, c.Engine}] {
			return false
		}
	}
	return true
}

func (s *localService) show(w http.ResponseWriter, r *http.Request) {
	id, file, previous := r.PathValue("job"), r.PathValue("file"), r.PathValue("previous")
	if !jobID.MatchString(id) || types[file] == "" || previous != "" && !jobID.MatchString(previous) {
		http.NotFound(w, r)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Another report is loading", 429)
		return
	}
	raw, p, err := s.db.Evidence(r.Context(), id)
	if err != nil {
		http.Error(w, "Assessment unavailable or evidence verification failed.", 409)
		return
	}
	entries, e := s.history(r.Context())
	if e != nil {
		http.Error(w, "Assessment origin unavailable", 503)
		return
	}
	mark := func(job string, report *report.Portfolio) string {
		for _, j := range entries {
			if j.ID != job {
				continue
			}
			label := origin(j.Revision)
			if j.Revision == platform.SavedRevision(policy("offline-packages")) {
				report.UseOfflineCoverage()
			}
			if label != "Imported evidence" && report.Practices != nil {
				for i := range report.Practices.Results {
					result := &report.Practices.Results[i]
					if result.EvidenceClass == "No observation" {
						continue
					}
					result.EvidenceClass = "Human attestation"
					if label == "Native · OCI inventory" {
						result.EvidenceClass = "Automatically observed · verified local archive"
					}
					if label == "Native · running worker" {
						result.EvidenceClass = "Automatically observed · evaluation process"
					}
				}
			}
			return label
		}
		return "Imported evidence"
	}
	currentOrigin := mark(id, p)
	if previous == "" && (file == "assessment.json" || file == "view") {
		s.interpret(r, p, time.Now().UTC())
	}
	var baselineOrigin string
	if previous != "" {
		_, base, e := s.db.Evidence(r.Context(), previous)
		if e == nil {
			baselineOrigin = mark(previous, base)
		}
		if e != nil || !sameScope(p, base) || p.Compare(base) != nil {
			http.Error(w, "Choose an earlier assessment with the same applications, assets and expected engines.", 409)
			return
		}
	}
	var out bytes.Buffer
	switch file {
	case "view", "history.json", "source.json":
		backend, e := s.reviews.Reviews(r.Context(), id)
		if e != nil {
			http.Error(w, "Review data unavailable", 503)
			return
		}
		session, _, e := console.LocalReview(r.Context(), backend, r.Header.Get("X-Local-Role"), r.Header.Get("X-Local-Key"), nil)
		if e != nil {
			http.Error(w, "Review history unavailable", 503)
			return
		}
		switch file {
		case "source.json":
			_, _, source, _ := backend.Source()
			out.Write(source)
		case "history.json":
			err = json.NewEncoder(&out).Encode(session.History)
		case "view":
			session.LocalOrigin, session.BaselineOrigin = currentOrigin, baselineOrigin
			session.ReportRoot = "/local/report/" + id
			if previous != "" {
				session.ReportRoot = "/local/compare/" + previous + "/" + id
			}
			session.DecisionURL = "/local/report/" + id + "/decision"
			if link := r.PathValue("link"); link != "" {
				session.ReportRoot = "/local/linked/" + link + "/" + id
				session.DecisionURL = session.ReportRoot + "/decision"
			}
			err = console.Render(&out, p, session)
		}
	case "snapshot.json":
		out.Write(raw)
	default:
		err = p.Write(&out, file[len("assessment."):])
	}
	if err != nil || out.Len() > 32<<20 {
		http.Error(w, "Report exceeds evaluation limits", 422)
		return
	}
	w.Header().Set("Content-Type", types[file])
	if file != "view" {
		w.Header().Set("Content-Disposition", `attachment; filename="local-`+id+"-"+file+`"`)
	}
	if _, err = w.Write(out.Bytes()); err != nil {
		return
	}
}
