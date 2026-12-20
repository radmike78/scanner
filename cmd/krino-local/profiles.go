package main

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net/http"

	"github.com/radmike78/scanner/internal/platform"
)

func (s *localService) preferences(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Local-Role") != "analyst" {
		http.Error(w, "Analyst key required", 403)
		return
	}
	if r.Method == http.MethodPost {
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var p platform.Profile
		if e != nil || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || s.db.SaveProfile(r.Context(), p) != nil {
			http.Error(w, "Check the unique profile ID, selection, scope and resource limits.", 422)
			return
		}
	}
	list, e := s.db.Profiles(r.Context())
	if e != nil {
		http.Error(w, "Profiles unavailable", 503)
		return
	}
	send(w, 200, list)
}
func (s *localService) registries(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Local-Role") != "analyst" {
		http.Error(w, "Analyst key required", 403)
		return
	}
	query := "registries"
	if r.Pattern == "GET /local/registry-pair/{id}" {
		query = "registry-pair"
	}
	w.Header().Set("Cache-Control", "no-store")
	b, e := s.db.List(r.Context(), query, r.PathValue("id"), 0)
	if e != nil {
		http.Error(w, "Registry history unavailable", 503)
		return
	}
	var rows []jsontext.Value
	if json.Unmarshal(b, &rows) != nil {
		http.Error(w, "Invalid registry history", 503)
		return
	}
	send(w, 200, rows)
}
