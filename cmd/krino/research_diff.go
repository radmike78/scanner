package main

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/report"
)

// The operator provides the pins and separate trust anchor. The incoming
// directory cannot choose any filenames, endpoints or signer identity.
func researchDiff(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("research-diff", flag.ContinueOnError)
	dir := fs.String("directory", "", "absolute private archive directory")
	key := fs.String("key", "", "separately provisioned private research public key path")
	prior := fs.String("prior", "", "approved prior SHA-256")
	next := fs.String("next", "", "approved candidate SHA-256")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bad := errors.New("expected distinct signed research revisions, a private absolute archive and a separate trusted public key")
	digest := regexp.MustCompile("^[a-f0-9]{64}$")
	if fs.NArg() != 0 || !digest.MatchString(*prior) || !digest.MatchString(*next) || *prior == *next {
		return bad
	}
	for _, name := range []string{*dir, *key} {
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil || !filepath.IsAbs(name) || resolved != name {
			return bad
		}
	}
	rel, err := filepath.Rel(*dir, *key)
	if err != nil || !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return bad
	}
	volume, err := fileguard.Directory(*dir)
	if err != nil {
		return bad
	}
	defer volume.Close()
	st, err := volume.Stat()
	if err != nil || st.Mode().Perm()&0077 != 0 {
		return bad
	}
	trusted, err := privatefile.Read(*key, 4096)
	if err != nil {
		return bad
	}
	open := func(pin string) (report.ResearchMedia, error) {
		doc, err := privatefile.Read(filepath.Join(*dir, pin+".json"), 16<<20)
		if err != nil {
			return report.ResearchMedia{}, bad
		}
		sig, err := privatefile.Read(filepath.Join(*dir, pin+".sig"), 64)
		if err != nil {
			return report.ResearchMedia{}, bad
		}
		return report.ResearchMedia{Document: bytes.NewReader(doc), Signature: bytes.NewReader(sig), Pin: pin}, nil
	}
	a, err := open(*prior)
	if err != nil {
		return err
	}
	b, err := open(*next)
	if err != nil {
		return err
	}
	delta, err := report.CompareResearch(a, b, bytes.NewReader(trusted), time.Now().UTC())
	if err != nil {
		return err
	}
	if !time.Now().Before(delta.Expires) {
		return bad
	}
	if err := json.MarshalWrite(out, delta); err != nil {
		return err
	}
	if len(delta.Omitted) > 0 {
		return errors.New("research coverage decreased, hold for separate review")
	}
	return nil
}
