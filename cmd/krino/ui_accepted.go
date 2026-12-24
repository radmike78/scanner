package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/access"
)

// Accepted risks: vulnerabilities somebody has decided to live with until
// a date. Recording one is a permission of its own, because it changes
// what every later report counts. Anyone who can open reports can read
// the list: the reports show it anyway.

func (s *uiServer) acceptedStore() *accept.Store {
	return &accept.Store{Path: filepath.Join(s.opt.dir, "accepted.json")}
}

func (s *uiServer) listAccepted(w http.ResponseWriter, r *http.Request) {
	list, err := s.acceptedStore().List()
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not read the accepted risks.")
		return
	}
	type view struct {
		accept.Risk
		Ended bool `json:"ended"`
	}
	now, out := time.Now().UTC(), []view{}
	for _, a := range list {
		out = append(out, view{Risk: a, Ended: a.Expired(now)})
	}
	s.reply(w, http.StatusOK, map[string]any{"accepted": out, "longest_days": int(accept.Longest.Hours() / 24)})
}

func (s *uiServer) addAccepted(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Vulnerability string `json:"vulnerability"`
		Where         string `json:"where"`
		Package       string `json:"package"`
		Reason        string `json:"reason"`
		Owner         string `json:"owner"`
		// Until is a date, as a date field gives it: 2027-03-01. The
		// acceptance runs to the end of that day.
		Until string `json:"until"`
	}
	if !s.read(w, r, &in) {
		return
	}
	now := time.Now().UTC()
	day, err := time.Parse("2006-01-02", in.Until)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, "Give the date it ends. Nothing is accepted without an end.")
		return
	}
	risk := accept.Risk{Vulnerability: in.Vulnerability, Where: in.Where, Package: in.Package, Reason: in.Reason, Owner: in.Owner,
		By: who(r).Name, At: now, Until: day.Add(24*time.Hour - time.Second)}
	if err := risk.Check(now); err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	where := risk.Where
	if where == "" {
		where = "everywhere"
	}
	// Recorded first: a decision like this is not made off the record.
	if !s.note(r, "accepted a risk", risk.Vulnerability, "ok", "in "+where+", until "+day.Format("2 Jan 2006")+", answered for by "+risk.Owner+": "+risk.Reason) {
		s.refuse(w, http.StatusInternalServerError, "Krino could not record that, so it was not done.")
		return
	}
	saved, err := s.acceptedStore().Add(risk)
	if err != nil {
		s.note(r, "accepted a risk", risk.Vulnerability, "failed", err.Error())
		s.refuse(w, http.StatusConflict, upperInitial(err.Error())+".")
		return
	}
	s.reply(w, http.StatusOK, map[string]string{"id": saved.ID})
}

func (s *uiServer) removeAccepted(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !uiID.MatchString(id) {
		s.refuse(w, http.StatusNotFound, "That accepted risk is not here.")
		return
	}
	gone, err := s.acceptedStore().Remove(id)
	if errors.Is(err, os.ErrNotExist) {
		s.refuse(w, http.StatusNotFound, "That accepted risk is not here.")
		return
	}
	if err != nil {
		s.refuse(w, http.StatusInternalServerError, "Krino could not remove it.")
		return
	}
	s.note(r, "ended the acceptance of a risk", gone.Vulnerability, "ok", "it was accepted by "+gone.By+" until "+gone.Until.Format("2 Jan 2006"))
	s.reply(w, http.StatusOK, map[string]string{"state": "ended"})
}

var _ = access.AcceptRisks

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}
