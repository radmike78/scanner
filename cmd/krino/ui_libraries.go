package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/bundle"
)

// Library fixes from the console. A fix to a library is made where the
// application is built from, so what the console can do with one is
// propose it: as a pull request to a repository an administrator has
// connected, for the people who own that code to review. It is what
// krino fix-libraries --repository does, started from a scan.

const uiLibraryMax = 3 * time.Minute

// libraries says what a scan's library fixes would change in a connected
// repository, and proposes the change as a pull request when asked to.
func (s *uiServer) libraries(w http.ResponseWriter, r *http.Request) {
	sc := s.find(r)
	if sc == nil {
		s.refuse(w, http.StatusNotFound, "That scan is not here.")
		return
	}
	var in struct {
		Repository string `json:"repository"`
		Propose    bool   `json:"propose"`
		AllowMajor bool   `json:"allow_major"`
	}
	if !s.read(w, r, &in) {
		return
	}
	s.mu.Lock()
	kind, state, target, id := sc.Kind, sc.State, sc.Target, sc.ID
	s.mu.Unlock()
	if kind != "image" || state != "done" {
		s.refuse(w, http.StatusConflict, "Library updates are proposed from the finished scan of one image.")
		return
	}
	b, err := bundle.Load(filepath.Join(s.opt.dir, id, "bundle.json"))
	if err != nil {
		s.refuse(w, http.StatusNotFound, "What that scan recorded is no longer saved. Scan again.")
		return
	}
	// The repository is one an administrator connected, found by its name
	// here. Nothing in the request names a repository, a file or a token.
	st := integrationStore(s.opt.file)
	src, conn, err := sourceFor(st, strings.TrimSpace(in.Repository))
	if err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	client, err := src.client(conn)
	if err != nil {
		s.refuse(w, http.StatusConflict, "The token for "+src.name+" could not be read. An administrator connects the repository again under Administration, Integrations.")
		return
	}
	what := fmt.Sprintf("image %s to %s (%s)", target, src.repo, src.name)
	if in.Propose {
		// A proposal is sent off this machine in someone's name, so it is
		// not sent unless the record of who asked can be written.
		if !s.note(r, "proposed library updates", what, "ok", "") {
			s.refuse(w, http.StatusInternalServerError, "Krino could not write its record of who did what, so it proposed nothing.")
			return
		}
	}
	// One at a time: two people proposing the same change would race to
	// make the same branch.
	s.proposing.Lock()
	defer s.proposing.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), uiLibraryMax)
	defer cancel()
	var said bytes.Buffer
	res, err := libFix{b: b, allowMajor: in.AllowMajor, client: client, repo: src.repo, files: src.files, base: src.base, draft: src.draft, dryRun: !in.Propose}.run(ctx, &said)
	if err != nil {
		if in.Propose {
			s.note(r, "library updates were not proposed", what, "failed", err.Error())
		}
		s.refuse(w, http.StatusBadGateway, "GitHub did not take that: "+upperInitial(err.Error())+".")
		return
	}
	if in.Propose && res.URL != "" {
		s.note(r, "opened a pull request", what, "ok", res.URL)
	}
	// What was written for someone at a terminal names options they do
	// not have here.
	text := strings.ReplaceAll(said.String(), "Run again with --allow-major to take it", "Tick \"Also take new major versions\" to take it")
	if i := strings.Index(text, "\nNothing was sent. This would open a pull request"); i >= 0 {
		text = text[:i]
	}
	if i := strings.Index(text, "\nOpened "); i >= 0 {
		text = text[:i]
	}
	s.reply(w, http.StatusOK, map[string]any{
		"text": strings.TrimSpace(text), "title": res.Title, "libraries": res.Wanted, "files": res.Changed,
		"url": res.URL, "note": res.Note, "repository": src.repo.String(), "proposed": in.Propose && res.URL != "",
	})
}
