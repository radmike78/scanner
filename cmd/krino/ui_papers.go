package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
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
	files, _, err := evidence.Build(evidence.Input{Findings: b.Findings, Graph: &b.Graph, Feeds: b.Feeds, Accepted: risks, History: hist,
		Now: at, Since: at.Add(-papersPeriod), Tool: "Krino " + version})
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
