package main

import (
	_ "embed"
	"encoding/json/v2"
	"errors"
	"flag"
	"github.com/radmike78/scanner/internal/automation"
	"html/template"
	"io"
	"time"
)

//go:embed image_review.html
var imagePage string

func reviewImage(w io.Writer, args []string) error {
	f := flag.NewFlagSet("image-review", flag.ContinueOnError)
	path := f.String("evidence", "", "private image trial packet")
	tenant := f.String("tenant", "", "expected tenant")
	authority := f.String("authority-sha256", "", "independent plan PEM pin")
	recorder := f.String("recorder-sha256", "", "Cosign lab recorder SPKI pin")
	assessor := f.String("assessor-sha256", "", "optional independent comparison SPKI pin")
	format := f.String("format", "json", "json or dashboard")
	if f.Parse(args) != nil || f.NArg() != 0 || *path == "" || *authority == "" || *tenant == "" || *recorder == "" || (*format != "json" && *format != "dashboard") {
		return errors.New("invalid image review options")
	}
	q, err := automation.ReviewImage(*path, *tenant, *authority, *recorder, *assessor, time.Now())
	if err != nil {
		return err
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
	return errors.New("image qualification held for independent review")
}
