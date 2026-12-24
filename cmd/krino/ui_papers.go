package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/evidence"
)

// papersPeriod is how far back a pack written from the console reports.
// FedRAMP asks for a report at least monthly.
const papersPeriod = 31 * 24 * time.Hour

func (s *uiServer) historyPath() string { return filepath.Join(s.opt.dir, "evidence-history.json") }

// history reads when each vulnerability was first found. A missing file is
// an empty history, not an error.
func (s *uiServer) history() (*evidence.History, error) {
	data, err := fileguard.Read(s.historyPath(), 64<<20, true)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h evidence.History
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// observe adds a finished scan to the history, so that the auditor papers
// for it, and for later scans of the same image, can say when each
// vulnerability was first found and when it stopped being found.
func (s *uiServer) observe(sc *uiScan) {
	b, err := bundle.Load(filepath.Join(s.opt.dir, sc.ID, "bundle.json"))
	if err != nil {
		return
	}
	s.papersMu.Lock()
	defer s.papersMu.Unlock()
	hist, err := s.history()
	if err != nil {
		// A history that cannot be read is left alone, not replaced.
		fmt.Fprintf(s.log, "the history of what was found could not be read, and was not added to: %v\n", err)
		return
	}
	s.mu.Lock()
	at := sc.Finished
	s.mu.Unlock()
	hist = evidence.Observe(evidence.Input{Findings: b.Findings, Graph: &b.Graph, History: hist, Now: at})
	data, err := json.MarshalIndent(hist, "", " ")
	if err != nil {
		return
	}
	if err := fileguard.Replace(s.historyPath(), func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
		fmt.Fprintf(s.log, "the history of what was found could not be saved: %v\n", err)
	}
}

// papers writes the auditor papers for one scan, as a zip. Downloading
// them changes nothing: the history was added to when the scan finished.
func (s *uiServer) papers(sc *uiScan, dir string) ([]byte, error) {
	b, err := bundle.Load(filepath.Join(dir, "bundle.json"))
	if err != nil {
		return nil, err
	}
	s.papersMu.Lock()
	hist, err := s.history()
	s.papersMu.Unlock()
	if err != nil {
		return nil, err
	}
	risks, err := s.acceptedStore().List()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	at := sc.Finished
	s.mu.Unlock()
	about, err := s.papersAbout()
	if err != nil {
		return nil, err
	}
	// An evaluation made after this scan is not part of what was known
	// when it was taken.
	evals := map[string]evidence.Evaluation{}
	for id, e := range about.Evaluations {
		if !e.At.After(at) {
			evals[id] = e
		}
	}
	files, _, err := evidence.Build(evidence.Input{Findings: b.Findings, Graph: &b.Graph, Feeds: b.Feeds, Accepted: risks, History: hist,
		Now: at, Since: at.Add(-papersPeriod), Tool: "Krino " + version,
		Class: about.Class, PackageURI: about.PackageURI, Product: about.Product, ProductVersion: about.ProductVersion, Evaluations: evals,
		Aware: about.awareBy(at)})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range files {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "auditor-papers/" + f.Name, Method: zip.Deflate, Modified: at})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.Data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// papersAbout is what an organisation says about itself for the auditor
// papers. Krino cannot know any of it: which FedRAMP class the service is
// certified at, where its package is published, what the product is
// called, and its own evaluation of each vulnerability. Without the class
// the papers measure nothing against a timeframe.
type papersAbout struct {
	Class          string `json:"fedramp_class"`
	PackageURI     string `json:"fedramp_package_uri"`
	Product        string `json:"product"`
	ProductVersion string `json:"product_version"`
	// Evaluations are kept as they were uploaded, with who uploaded them.
	Evaluations   map[string]evidence.Evaluation `json:"evaluations,omitempty"`
	EvaluationsBy string                         `json:"evaluations_by,omitempty"`
	EvaluationsAt time.Time                      `json:"evaluations_at,omitzero"`
	// Aware is when the organisation became aware that a vulnerability in
	// its product is being exploited. The European notices count their
	// deadlines from then, and nothing but the organisation knows it.
	Aware map[string]time.Time `json:"became_aware,omitempty"`
}

// maxAware bounds how many awareness times are kept.
const maxAware = 500

// setAware records when the organisation became aware of exploitation of
// one vulnerability, or forgets it when at is the zero time. It says what
// is wrong, in words for the person who typed it, or returns "".
func (a *papersAbout) setAware(id string, at, now time.Time) string {
	id = strings.ToUpper(strings.TrimSpace(id))
	switch {
	case !accept.ValidID(id):
		return "A vulnerability is named by its identifier, like CVE-2026-1234."
	case at.IsZero():
		delete(a.Aware, id)
		if len(a.Aware) == 0 {
			a.Aware = nil
		}
		return ""
	case at.After(now):
		return "That time has not happened yet."
	case at.Before(now.AddDate(-20, 0, 0)):
		return "That time is too long ago to be meant."
	}
	if _, ok := a.Aware[id]; !ok && len(a.Aware) >= maxAware {
		return "That is more awareness times than Krino keeps. Remove the ones no longer needed."
	}
	if a.Aware == nil {
		a.Aware = map[string]time.Time{}
	}
	a.Aware[id] = at.UTC().Truncate(time.Second)
	return ""
}

// awareBy returns the awareness times that had happened by a moment: a
// paper written for an earlier scan does not know what was learned later.
func (a papersAbout) awareBy(at time.Time) map[string]time.Time {
	var out map[string]time.Time
	for id, t := range a.Aware {
		if !t.After(at) {
			if out == nil {
				out = map[string]time.Time{}
			}
			out[id] = t
		}
	}
	return out
}

// maxEvaluations bounds an uploaded file of evaluations.
const maxEvaluations = 4 << 20

func papersAboutPath(dir string) string { return filepath.Join(dir, "papers-settings.json") }

// readPapersAbout reads what is saved for the auditor papers in a
// console's directory. Nothing saved is not an error.
func readPapersAbout(dir string) (papersAbout, error) {
	var about papersAbout
	data, err := fileguard.Read(papersAboutPath(dir), 2*maxEvaluations, true)
	if errors.Is(err, fs.ErrNotExist) {
		return about, nil
	}
	if err != nil {
		return about, err
	}
	return about, json.Unmarshal(data, &about)
}

func savePapersAbout(dir string, about papersAbout) error {
	data, err := json.MarshalIndent(about, "", " ")
	if err != nil {
		return err
	}
	return fileguard.Replace(papersAboutPath(dir), func(w io.Writer) error { _, err := w.Write(data); return err })
}

func (s *uiServer) papersAbout() (papersAbout, error) { return readPapersAbout(s.opt.dir) }

func (s *uiServer) savePapersAbout(about papersAbout) error { return savePapersAbout(s.opt.dir, about) }

// tidy trims what was typed and says what is wrong with it, in words for
// the person who typed it, or returns "".
func (a *papersAbout) tidy() string {
	a.Class, a.PackageURI = strings.ToLower(strings.TrimSpace(a.Class)), strings.TrimSpace(a.PackageURI)
	a.Product, a.ProductVersion = strings.TrimSpace(a.Product), strings.TrimSpace(a.ProductVersion)
	switch {
	case a.Class != "" && a.Class != "b" && a.Class != "c" && a.Class != "d":
		return "The FedRAMP class is b, c or d, or left empty."
	case len(a.PackageURI) > 2000 || len(a.Product) > 200 || len(a.ProductVersion) > 100:
		return "One of those is too long."
	case strings.ContainsAny(a.PackageURI+a.Product+a.ProductVersion, "\r\n\x00"):
		return "Each of those is one line."
	}
	if a.PackageURI != "" {
		if u, err := url.Parse(a.PackageURI); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
			return "The package address is a web address, like https://example.com/fedramp/overview."
		}
	}
	return ""
}

// readEvaluations reads a filled-in copy of evaluations-to-fill-in.json.
// Lines nobody filled in are left out.
func readEvaluations(raw []byte, now time.Time) (map[string]evidence.Evaluation, error) {
	evals := map[string]evidence.Evaluation{}
	if err := json.Unmarshal(raw, &evals); err != nil {
		return nil, errors.New("that is not in the form of evaluations-to-fill-in.json from the auditor papers")
	}
	for id, e := range evals {
		if e.At.IsZero() && e.Rating == nil && e.LikelyExploitable == nil && e.InternetReachable == nil && e.Disposition == "" {
			delete(evals, id)
			continue
		}
		if err := e.Check(id, now); err != nil {
			return nil, err
		}
	}
	return evals, nil
}

// setEvaluations replaces the evaluations that are kept. None removes them.
func (a *papersAbout) setEvaluations(evals map[string]evidence.Evaluation, by string, now time.Time) {
	a.Evaluations, a.EvaluationsBy, a.EvaluationsAt = evals, by, now
	if len(evals) == 0 {
		a.Evaluations, a.EvaluationsBy, a.EvaluationsAt = nil, "", time.Time{}
	}
}

// classSaid names a class for the record.
func classSaid(class string) string {
	if class == "" {
		return "no FedRAMP class"
	}
	return "FedRAMP class " + strings.ToUpper(class)
}

// papersView is what the settings page is shown: everything but the
// evaluations themselves, which can be thousands of lines.
func papersView(about papersAbout) map[string]any {
	out := map[string]any{"fedramp_class": about.Class, "fedramp_package_uri": about.PackageURI, "product": about.Product,
		"product_version": about.ProductVersion, "evaluations": len(about.Evaluations)}
	if len(about.Evaluations) > 0 {
		out["evaluations_by"], out["evaluations_at"] = about.EvaluationsBy, about.EvaluationsAt.UTC().Format(time.RFC3339)
	}
	type aware struct {
		Vulnerability string `json:"vulnerability"`
		At            string `json:"at"`
	}
	list := []aware{}
	for id, t := range about.Aware {
		list = append(list, aware{id, t.UTC().Format(time.RFC3339)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Vulnerability < list[j].Vulnerability })
	out["became_aware"] = list
	return out
}

func (s *uiServer) papersSettings(w http.ResponseWriter, _ *http.Request) {
	s.papersMu.Lock()
	about, err := s.papersAbout()
	s.papersMu.Unlock()
	if err != nil {
		fmt.Fprintf(s.log, "the settings for the auditor papers could not be read: %v\n", err)
		s.refuse(w, http.StatusInternalServerError, "The settings for the auditor papers could not be read.")
		return
	}
	s.reply(w, http.StatusOK, papersView(about))
}

func (s *uiServer) putPapersSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Class          string `json:"fedramp_class"`
		PackageURI     string `json:"fedramp_package_uri"`
		Product        string `json:"product"`
		ProductVersion string `json:"product_version"`
	}
	if !s.read(w, r, &in) {
		return
	}
	typed := papersAbout{Class: in.Class, PackageURI: in.PackageURI, Product: in.Product, ProductVersion: in.ProductVersion}
	if problem := typed.tidy(); problem != "" {
		s.refuse(w, http.StatusBadRequest, problem)
		return
	}
	in.Class, in.PackageURI, in.Product, in.ProductVersion = typed.Class, typed.PackageURI, typed.Product, typed.ProductVersion
	s.papersMu.Lock()
	about, err := s.papersAbout()
	if err == nil {
		about.Class, about.PackageURI, about.Product, about.ProductVersion = in.Class, in.PackageURI, in.Product, in.ProductVersion
		err = s.savePapersAbout(about)
	}
	s.papersMu.Unlock()
	if err != nil {
		s.note(r, "changed the settings for auditor papers", "", "failed", err.Error())
		s.refuse(w, http.StatusInternalServerError, "The settings could not be saved.")
		return
	}
	s.note(r, "changed the settings for auditor papers", "", "ok", classSaid(in.Class))
	s.reply(w, http.StatusOK, papersView(about))
}

// putEvaluations takes a filled-in copy of evaluations-to-fill-in.json
// from the auditor papers. It replaces what was uploaded before; an empty
// file removes it.
func (s *uiServer) putEvaluations(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEvaluations))
	if err != nil {
		s.refuse(w, http.StatusRequestEntityTooLarge, "That file is larger than Krino takes for evaluations.")
		return
	}
	now := time.Now().UTC()
	evals, err := readEvaluations(raw, now)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
		return
	}
	by := who(r).Name
	s.papersMu.Lock()
	about, err := s.papersAbout()
	if err == nil {
		about.setEvaluations(evals, by, now)
		err = s.savePapersAbout(about)
	}
	s.papersMu.Unlock()
	if err != nil {
		s.note(r, "uploaded evaluations for auditor papers", "", "failed", err.Error())
		s.refuse(w, http.StatusInternalServerError, "The evaluations could not be saved.")
		return
	}
	s.note(r, "uploaded evaluations for auditor papers", "", "ok", fmt.Sprintf("%d evaluations", len(evals)))
	s.reply(w, http.StatusOK, papersView(about))
}

// putAware records when the organisation became aware that a
// vulnerability in its product is being exploited, or forgets it.
func (s *uiServer) putAware(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Vulnerability string `json:"vulnerability"`
		At            string `json:"at"`
		Remove        bool   `json:"remove"`
	}
	if !s.read(w, r, &in) {
		return
	}
	var at time.Time
	if !in.Remove {
		var err error
		if at, err = time.Parse(time.RFC3339, strings.TrimSpace(in.At)); err != nil {
			s.refuse(w, http.StatusBadRequest, "Say when you became aware: a date and a time.")
			return
		}
	}
	id := strings.ToUpper(strings.TrimSpace(in.Vulnerability))
	s.papersMu.Lock()
	about, err := s.papersAbout()
	problem := ""
	if err == nil {
		if problem = about.setAware(id, at, time.Now().UTC()); problem == "" {
			err = s.savePapersAbout(about)
		}
	}
	s.papersMu.Unlock()
	if problem != "" {
		s.refuse(w, http.StatusBadRequest, problem)
		return
	}
	action := "recorded when exploitation became known"
	if in.Remove {
		action = "removed when exploitation became known"
	}
	if err != nil {
		s.note(r, action, id, "failed", err.Error())
		s.refuse(w, http.StatusInternalServerError, "That could not be saved.")
		return
	}
	detail := ""
	if !in.Remove {
		detail = at.UTC().Format(time.RFC3339)
	}
	s.note(r, action, id, "ok", detail)
	s.reply(w, http.StatusOK, papersView(about))
}
