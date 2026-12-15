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
