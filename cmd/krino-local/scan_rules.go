package main

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/internal/platform"
)

// Only the private gateway supplies an owner. Neither a session rotation nor
// a replacement policy transfers the user's standing authorization.
func approvedThrough(p platform.ScanPlan, c imageaudit.Catalog, when time.Time) time.Time {
	v := p.Request.Selection
	if !p.Valid() || v.Policy != c.Policy || !slices.Contains(c.Images, v.Image) || p.Successor != nil && !slices.Contains(c.Images, *p.Successor) || !canSchedule(c, v.Engines, when) {
		return time.Time{}
	}
	var until time.Time
	for _, engine := range v.Engines {
		if c.MediaIssues[engine] == "" && c.Feeds[engine].After(until) {
			until = c.Feeds[engine]
		}
	}
	if c.Expires.Before(until) {
		return c.Expires
	}
	return until
}

func (s *localService) scanRules(w http.ResponseWriter, r *http.Request) {
	owner := r.Header.Get("X-Local-Key")
	if r.Header.Get("X-Local-Role") != "analyst" || !imageaudit.Pin.MatchString(owner) {
		http.Error(w, "Analyst key required", 403)
		return
	}
	id := r.PathValue("id")
	if id != "" && !jobID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if id == "" && r.Method == "POST" && r.URL.Path == "/local/scan-rules" {
		var p platform.ScanPlan
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || !p.Valid() {
			http.Error(w, "Choose one approved image and a valid schedule.", 422)
			return
		}
		c, e := s.audit.catalog(r.Context())
		if e != nil {
			http.Error(w, "Image worker unavailable.", 503)
			return
		}
		end := approvedThrough(p, c, time.Now().Add(time.Duration(p.Count*p.Seconds)*time.Second))
		if end.IsZero() {
			http.Error(w, "Refresh approvals or shorten the schedule. At least one selected scanner must cover the entire period.", 409)
			return
		}
		created, e := s.db.AddScanRule(r.Context(), owner, p, end)
		if e != nil {
			http.Error(w, "Check for a duplicate schedule, expired registry access or full schedule history.", 409)
			return
		}
		send(w, 201, created)
		return
	}
	rules, e := s.db.ScanRules(r.Context(), owner, id)
	if e != nil {
		http.Error(w, "Could not update schedules. Refresh and check current access.", 409)
		return
	}
	if r.URL.Path != "/internal/scan-clock" {
		send(w, 200, rules)
		return
	}
	var c imageaudit.Catalog
	for _, rule := range rules {
		if rule.State != "scheduled" || time.Now().Before(rule.Due) {
			continue
		}
		if c.Policy == "" {
			c, e = s.audit.catalog(r.Context())
			if e != nil {
				http.Error(w, "Waiting for worker", 503)
				return
			}
		}
		ready := !approvedThrough(rule.Plan, c, time.Now()).IsZero()
		if e = s.db.TickScanRule(r.Context(), owner, rule, ready); e != nil {
			http.Error(w, "Schedule clock unavailable", 503)
			return
		}
	}
	w.WriteHeader(204)
}
