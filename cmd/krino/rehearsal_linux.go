package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/radmike78/scanner/internal/automation"
	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

func rehearsal(out io.Writer, args []string) error {
	fs := flag.NewFlagSet("rehearse", flag.ContinueOnError)
	mode := fs.String("mode", "advisory", "advisory or assisted")
	state := fs.String("state", "", "private disposable lab state")
	inspect := fs.String("observations", "", "read-only local lab observations")
	format := fs.String("format", "json", "json, dashboard, before, after or recovery")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("no target arguments accepted")
	}
	formats := map[string]int{"before": 0, "after": 1, "recovery": 2}
	_, phase := formats[*format]
	if !phase && *format != "json" && *format != "dashboard" {
		return errors.New("unsupported format")
	}
	var result automation.Rehearsal
	var runErr error
	switch {
	case *mode == "advisory" && *state == "" && *inspect == "" && *format == "json":
		_, err := fmt.Fprintln(out, `{"mode":"advisory","execution":false,"scope":"Disposable certifi rehearsal only. Assisted requires an independent lab permit. Production and autonomous modes are disabled."}`)
		return err
	case *mode == "assisted" && *state != "" && *inspect == "":
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		result, runErr = automation.Rehearse(ctx, *state)
		if result.State == "" {
			return runErr
		}
	case *mode == "advisory" && *inspect != "" && *state == "":
		raw, err := fileguard.Read(*inspect, 4096, true)
		if err != nil {
			return err
		}
		result, err = automation.Inspect(raw)
		if err != nil {
			return err
		}
		if len(result.Failed) > 0 {
			runErr = errors.New("replayed checks blocked")
		}
	default:
		return errors.New("use advisory with optional --observations or assisted with --state only")
	}
	if *format == "json" {
		return errors.Join(runErr, json.MarshalWrite(out, result))
	}
	p, err := result.Portfolio(formats[*format])
	if err != nil {
		return errors.Join(runErr, err)
	}
	if phase {
		return errors.Join(runErr, p.Write(out, "json"))
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return errors.Join(runErr, console.Render(out, p, console.Session{Lab: raw}))
}

func attachTrial(result map[string]any, path string, a, b report.FileRecord) (bool, error) {
	data, err := fileguard.Read(path, 4096, false)
	if err != nil {
		return true, err
	}
	lab, err := automation.Inspect(data)
	if err != nil {
		return true, err
	}
	if _, err = lab.Portfolio(0); err != nil {
		return true, err
	}
	for i, r := range []report.FileRecord{a, b, a} {
		if r.Artifact != "sha256:"+lab.Run.Events[i].Wheel || len(r.Inventory.Packages) != 1 || r.Inventory.Gaps != 0 || r.Inventory.Packages[0].PURL != "pkg:pypi/certifi@"+lab.Run.Probes[i].Version {
			return true, errors.New("inconsistent trial or wheel inventory")
		}
	}
	result["lab_replay"] = lab
	return len(lab.Failed) != 0, nil
}
