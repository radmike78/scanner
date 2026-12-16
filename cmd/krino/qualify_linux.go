package main

import (
	_ "embed"
	"encoding/json/v2"
	"errors"
	"flag"
	"html/template"
	"io"

	"github.com/radmike78/scanner/internal/automation"
)

//go:embed qualification.html
var qualificationPage string

func qualifyGuest(w io.Writer, args []string) error {
	opts := flag.NewFlagSet("qualify-guest", flag.ContinueOnError)
	dir := opts.String("evidence", "", "private evidence directory")
	profile := opts.String("profile", "", "independently approved qualification policy")
	observations := opts.String("observations", "", "provider observations only")
	format := opts.String("format", "json", "json or dashboard")
	if err := opts.Parse(args); err != nil {
		return err
	}
	if opts.NArg() != 0 || *format != "json" && *format != "dashboard" || (*observations == "") != (*dir != "" && *profile != "") || *observations != "" && (*dir != "" || *profile != "") {
		return errors.New("use --evidence DIR --profile FILE or --observations FILE and optional --format json|dashboard")
	}
	var q automation.Qualification
	var err error
	if *observations != "" {
		q, err = automation.InspectGuest(*observations)
	} else {
		q, err = automation.Qualify(*dir, *profile)
	}
	if err != nil {
		return err
	}
	if *format == "dashboard" {
		page, err := template.New("assurance").Parse(qualificationPage)
		if err != nil {
			return err
		}
		err = page.Execute(w, q)
	} else {
		var raw []byte
		raw, err = json.Marshal(q)
		if err == nil {
			_, err = w.Write(append(raw, '\n'))
		}
	}
	if err == nil && !q.Ready {
		return errors.New("qualification held for independent review")
	}
	return err
}
