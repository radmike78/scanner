package main

import (
	_ "embed"
	"encoding/json/v2"
	"errors"
	"flag"
	"html/template"
	"io"
	"time"

	"github.com/radmike78/scanner/internal/automation"
)

//go:embed image_review.html
var imagePage string

func reviewImage(w io.Writer, args []string) error {
	f := flag.NewFlagSet("image-review", flag.ContinueOnError)
	path := f.String("evidence", "", "private image trial packet")
	images := f.String("images", "", "private directory with original and candidate OCI layouts")
	tenant := f.String("tenant", "", "expected tenant")
	authority := f.String("authority-sha256", "", "independent plan PEM pin")
	recorder := f.String("recorder-sha256", "", "Cosign lab recorder SPKI pin")
	assessor := f.String("assessor-sha256", "", "optional independent comparison SPKI pin")
	release := f.String("release-sha256", "", "optional candidate signer SPKI pin")
	approver := f.String("approval-sha256", "", "optional human reviewer SPKI pin")
	var repair string
	f.Func("expected-repair-sha256", "compare with the independently obtained console repair digest", func(v string) error {
		if repair != "" || len(v) != 64 {
			return errors.New("one expected repair digest required")
		}
		repair = v
		return nil
	})
	format := f.String("format", "json", "json or dashboard")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || *authority == "" || *tenant == "" || *recorder == "" || (*format != "json" && *format != "dashboard") {
		return errors.New("invalid image review options")
	}
	q, err := automation.ReviewImage(*path, *images, *tenant, *authority, *recorder, *assessor, *release, *approver, time.Now())
	if err != nil {
		return err
	}
	if repair != "" {
		if repair != q.RepairDigest {
			return errors.New("repair digest missing or mismatched")
		}
		q.MatchedRepair = true
	}
	if *format == "dashboard" {
		t, e := template.New("trial").Parse(imagePage)
		if e != nil {
			return e
		}
		err = t.Execute(w, q)
	} else {
		var raw []byte
		raw, err = json.Marshal(q, json.Deterministic(true))
		if err == nil {
			_, err = w.Write(append(raw, '\n'))
		}
	}
	if err != nil {
		return err
	}
	if q.Approved {
		return nil
	}
	return errors.New("image qualification held for independent review")
}
