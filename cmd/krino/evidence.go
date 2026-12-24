package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/evidence"
)

// evidenceCmd writes, from a scan, the papers an auditor or a regulator
// asks for. It writes files. It sends nothing to anyone.
func evidenceCmd(args []string) error { return writeEvidence(args, os.Stdout, time.Now()) }

func writeEvidence(args []string, out io.Writer, now time.Time) error {
	fl := flag.NewFlagSet("evidence", flag.ContinueOnError)
	bundlePath := fl.String("bundle", "", "the scan to write from, as krino scan or krino assess wrote it with --output")
	dir := fl.String("out", "", "the directory to write the papers into")
	acceptedFile := fl.String("accepted", "", "a file of accepted risks, as krino ui keeps them")
	historyFile := fl.String("history", "", "a file Krino keeps between runs: when each vulnerability was first found and when it stopped being found. Created if it is not there")
	evalFile := fl.String("evaluations", "", "your own evaluation of each vulnerability, in the form of evaluations-to-fill-in.json")
	class := fl.String("fedramp-class", "", "your FedRAMP certification class: b, c or d. Without it nothing is measured against a timeframe")
	packageURI := fl.String("fedramp-package-uri", "", "the address of your FedRAMP Certification Package Overview")
	sinceText := fl.String("since", "", "the start of the period to report on, as 2026-12-01 or 2026-12-01T00:00:00Z (default: the last report in --history)")
	product := fl.String("product", "", "the name your product is sold under, for the European drafts (default: the image's name)")
	productVersion := fl.String("product-version", "", "the affected version of that product")
	var saved papersAbout
	noSaved := fl.Bool("no-saved", false, "do not use what is saved for auditor papers with krino ui papers or in the console's settings")
	var aware repeated
	fl.Var(&aware, "aware", "when you became aware that a vulnerability in your product is being exploited, as CVE-2026-1234=2026-12-20T09:30:00Z (repeatable)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *bundlePath == "" || *dir == "" || fl.NArg() != 0 {
		return fmt.Errorf("usage: krino evidence --bundle FILE --out DIR [--history FILE] [--accepted FILE] [--evaluations FILE] [--fedramp-class b|c|d] [--fedramp-package-uri URI]")
	}
	in := evidence.Input{Now: now.UTC(), Tool: "Krino " + version, Class: strings.ToLower(*class), PackageURI: *packageURI, Product: *product, ProductVersion: *productVersion}
	// What only the organisation knows is typed once, in the console or
	// with krino ui papers, and used here unless something else is given.
	if !*noSaved {
		if home, err := uiDir(""); err == nil {
			if kept, err := readPapersAbout(home); err == nil {
				saved = kept
				var used []string
				use := func(to *string, from, what string) {
					if *to == "" && from != "" {
						*to = from
						used = append(used, what)
					}
				}
				use(&in.Class, saved.Class, "FedRAMP class "+strings.ToUpper(saved.Class))
				use(&in.PackageURI, saved.PackageURI, "the package address")
				use(&in.Product, saved.Product, "the product name")
				use(&in.ProductVersion, saved.ProductVersion, "the product version")
				if *evalFile == "" && len(saved.Evaluations) > 0 {
					in.Evaluations = map[string]evidence.Evaluation{}
					for id, e := range saved.Evaluations {
						// One made after this report's time was not known then.
						if !e.At.After(in.Now) {
							in.Evaluations[id] = e
						}
					}
					used = append(used, count(len(in.Evaluations), "evaluation", "evaluations"))
				}
				if n := len(saved.awareBy(in.Now)); n > 0 {
					used = append(used, count(n, "time you became aware of exploitation", "times you became aware of exploitation"))
				}
				if len(used) > 0 {
					fmt.Fprintf(out, "Using what is saved for auditor papers: %s. (krino ui papers shows it; --no-saved leaves it out.)\n", strings.Join(used, ", "))
				}
			}
		}
	}
	if in.PackageURI != "" {
		if u, err := url.Parse(in.PackageURI); err != nil || u.Scheme == "" {
			return fmt.Errorf("--fedramp-package-uri: %q is not an address. It looks like https://example.com/fedramp/overview", in.PackageURI)
		}
	}
	if *sinceText != "" {
		t, err := parseWhen(*sinceText)
		if err != nil {
			return fmt.Errorf("--since: %w", err)
		}
		in.Since = t
	}
	for _, a := range aware {
		id, at, ok := strings.Cut(a, "=")
		if !ok {
			return fmt.Errorf("--aware %q: it is written as CVE-2026-1234=2026-12-20T09:30:00Z", a)
		}
		t, err := parseWhen(at)
		if err != nil {
			return fmt.Errorf("--aware %s: %w", id, err)
		}
		if t.After(in.Now) {
			return fmt.Errorf("--aware %s: %s has not happened yet", id, at)
		}
		if in.Aware == nil {
			in.Aware = map[string]time.Time{}
		}
		in.Aware[strings.ToUpper(strings.TrimSpace(id))] = t
	}
	// What is saved stands unless this run says otherwise for the same
	// vulnerability.
	for id, t := range saved.awareBy(in.Now) {
		if _, given := in.Aware[id]; !given {
			if in.Aware == nil {
				in.Aware = map[string]time.Time{}
			}
			in.Aware[id] = t
		}
	}
	b, err := bundle.Load(*bundlePath)
	if err != nil {
		return err
	}
	in.Findings, in.Graph, in.Feeds = b.Findings, &b.Graph, b.Feeds
	if *acceptedFile != "" {
		if in.Accepted, err = accept.Read(*acceptedFile); err != nil {
			return err
		}
	}
	if *historyFile != "" {
		data, err := fileguard.Read(*historyFile, 64<<20, true)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return fmt.Errorf("--history: %w", err)
		default:
			var h evidence.History
			if err := json.Unmarshal(data, &h); err != nil {
				return fmt.Errorf("--history: %s is not a history file Krino wrote: %w", *historyFile, err)
			}
			in.History = &h
		}
	}
	if *evalFile != "" {
		data, err := fileguard.Read(*evalFile, 64<<20, false)
		if err != nil {
			return fmt.Errorf("--evaluations: %w", err)
		}
		if err := json.Unmarshal(data, &in.Evaluations); err != nil {
			return fmt.Errorf("--evaluations: %s is not in the form of evaluations-to-fill-in.json: %w", *evalFile, err)
		}
		for id, e := range in.Evaluations {
			// A line nobody filled in is not an evaluation.
			if e.At.IsZero() && e.Rating == nil && e.LikelyExploitable == nil && e.InternetReachable == nil && e.Disposition == "" {
				delete(in.Evaluations, id)
			}
		}
	}
	files, hist, err := evidence.Build(in)
	if err != nil {
		return err
	}
	// The papers name what is vulnerable and where. They are written for
	// the person running this and nobody else.
	for _, f := range files {
		target := filepath.Join(*dir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		data := f.Data
		if err := fileguard.Replace(target, func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	if *historyFile != "" {
		data, err := json.MarshalIndent(hist, "", "  ")
		if err != nil {
			return err
		}
		if err := fileguard.Replace(*historyFile, func(w io.Writer) error { _, err := w.Write(append(data, '\n')); return err }); err != nil {
			return fmt.Errorf("--history: %w", err)
		}
	}
	fmt.Fprintf(out, "%d papers written to %s. Start with %s.\n", len(files), *dir, filepath.Join(*dir, "README.md"))
	fmt.Fprintln(out, "They are drafts. Krino has sent nothing to anyone: a person completes each one and sends it.")
	if *historyFile == "" {
		fmt.Fprintln(out, "No --history file was given, so every vulnerability is dated from this scan. Give one, and keep it, so that the next report can say when each was first found and which have gone.")
	}
	return nil
}

// parseWhen reads a day or a moment.
func parseWhen(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%q is not a date. Write 2026-12-01 or 2026-12-01T09:30:00Z", s)
}
