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
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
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
		Class: about.Class, PackageURI: about.PackageURI, Product: about.Product, ProductVersion: about.ProductVersion, Evaluations: evals})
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
}

// maxEvaluations bounds an uploaded file of evaluations.
const maxEvaluations = 4 << 20

func (s *uiServer) papersAboutPath() string { return filepath.Join(s.opt.dir, "papers-settings.json") }

func (s *uiServer) papersAbout() (papersAbout, error) {
	var about papersAbout
	data, err := fileguard.Read(s.papersAboutPath(), 2*maxEvaluations, true)
	if errors.Is(err, fs.ErrNotExist) {
		return about, nil
	}
	if err != nil {
		return about, err
	}
	return about, json.Unmarshal(data, &about)
}

func (s *uiServer) savePapersAbout(about papersAbout) error {
	data, err := json.MarshalIndent(about, "", " ")
	if err != nil {
		return err
	}
	return fileguard.Replace(s.papersAboutPath(), func(w io.Writer) error { _, err := w.Write(data); return err })
}

// papersView is what the settings page is shown: everything but the
// evaluations themselves, which can be thousands of lines.
func papersView(about papersAbout) map[string]any {
	out := map[string]any{"fedramp_class": about.Class, "fedramp_package_uri": about.PackageURI, "product": about.Product,
		"product_version": about.ProductVersion, "evaluations": len(about.Evaluations)}
	if len(about.Evaluations) > 0 {
		out["evaluations_by"], out["evaluations_at"] = about.EvaluationsBy, about.EvaluationsAt.UTC().Format(time.RFC3339)
	}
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
	in.Class, in.PackageURI = strings.ToLower(strings.TrimSpace(in.Class)), strings.TrimSpace(in.PackageURI)
	in.Product, in.ProductVersion = strings.TrimSpace(in.Product), strings.TrimSpace(in.ProductVersion)
	problem := ""
	switch {
	case in.Class != "" && in.Class != "b" && in.Class != "c" && in.Class != "d":
		problem = "The FedRAMP class is b, c or d, or left empty."
	case len(in.PackageURI) > 2000 || len(in.Product) > 200 || len(in.ProductVersion) > 100:
		problem = "One of those is too long."
	case strings.ContainsAny(in.PackageURI+in.Product+in.ProductVersion, "\r\n\x00"):
		problem = "Each of those is one line."
	}
	if problem == "" && in.PackageURI != "" {
		if u, err := url.Parse(in.PackageURI); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
			problem = "The package address is a web address, like https://example.com/fedramp/overview."
		}
	}
	if problem != "" {
		s.refuse(w, http.StatusBadRequest, problem)
		return
	}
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
	class := "no FedRAMP class"
	if in.Class != "" {
		class = "FedRAMP class " + strings.ToUpper(in.Class)
	}
	s.note(r, "changed the settings for auditor papers", "", "ok", class)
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
	evals := map[string]evidence.Evaluation{}
	if err := json.Unmarshal(raw, &evals); err != nil {
		s.refuse(w, http.StatusBadRequest, "That is not in the form of evaluations-to-fill-in.json from the auditor papers.")
		return
	}
	now := time.Now().UTC()
	for id, e := range evals {
		// A line nobody filled in is not an evaluation.
		if e.At.IsZero() && e.Rating == nil && e.LikelyExploitable == nil && e.InternetReachable == nil && e.Disposition == "" {
			delete(evals, id)
			continue
		}
		if err := e.Check(id, now); err != nil {
			s.refuse(w, http.StatusBadRequest, upperInitial(err.Error())+".")
			return
		}
	}
	by := who(r).Name
	s.papersMu.Lock()
	about, err := s.papersAbout()
	if err == nil {
		about.Evaluations, about.EvaluationsBy, about.EvaluationsAt = evals, by, now
		if len(evals) == 0 {
			about.Evaluations, about.EvaluationsBy, about.EvaluationsAt = nil, "", time.Time{}
		}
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
