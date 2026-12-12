package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/radmike78/scanner/pkg/report"
)

func reportCmd(w io.Writer, args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	snapshot := fs.String("snapshot", "", "local krino.snapshot/v1 JSON")
	bundle := fs.String("bundle", "", "local Krino bundle")
	previous := fs.String("previous", "", "earlier input of the same type")
	app := fs.String("application", "", "exact application label")
	format := fs.String("format", "json", "json, html or csv")
	require := fs.Bool("require-complete", false, "fail after writing if the current scope has incomplete coverage")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || (*snapshot == "") == (*bundle == "") {
		return errors.New("report requires exactly one --snapshot FILE or --bundle FILE")
	}
	native := *bundle != ""
	read := func(path string) (*report.Portfolio, error) {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("report input must be a regular file")
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return report.ReadPortfolio(f, native, *app)
	}
	path := *snapshot
	if native {
		path = *bundle
	}
	p, err := read(path)
	if err != nil {
		return err
	}
	if *previous != "" {
		old, err := read(*previous)
		if err != nil {
			return fmt.Errorf("previous report: %w", err)
		}
		if err := p.Compare(old); err != nil {
			return err
		}
	}
	if err := p.Write(w, *format); err != nil {
		return err
	}
	if *require && p.Totals.Gaps > 0 {
		return fmt.Errorf("incomplete coverage for %d expected runs", p.Totals.Gaps)
	}
	return nil
}
