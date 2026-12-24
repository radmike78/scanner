package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/bundle"
	"github.com/radmike78/scanner/pkg/sbom"
)

// bomCmd writes a scan's list of what is installed as a software bill of
// materials. It reads a scan that was saved, so it needs no network and no
// second look at the image.
func bomCmd(out io.Writer, args []string) error {
	fl := flag.NewFlagSet("bom", flag.ContinueOnError)
	bundlePath := fl.String("bundle", "", "a scan saved with krino scan --format json --output FILE")
	format := fl.String("format", "cyclonedx", "cyclonedx (CycloneDX 1.6) or spdx (SPDX 2.3)")
	output := fl.String("output", "", "the file to write (default: print it)")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *bundlePath == "" || fl.NArg() != 0 {
		return fmt.Errorf("usage: krino bom --bundle FILE [--format cyclonedx|spdx] [--output FILE]")
	}
	b, err := bundle.Load(*bundlePath)
	if err != nil {
		return err
	}
	data, err := billOfMaterials(b, strings.ToLower(*format))
	if err != nil {
		return err
	}
	if *output == "" {
		_, err = out.Write(data)
		return err
	}
	return fileguard.Store(*output, data)
}

// billOfMaterials lists what a scan found installed. The document is dated
// by when the scan looked, so the same scan always gives the same bytes.
func billOfMaterials(b *bundle.Bundle, format string) ([]byte, error) {
	var made time.Time
	assets := make([]*asset.Asset, 0, len(b.Graph.Assets))
	for i := range b.Graph.Assets {
		a := &b.Graph.Assets[i]
		assets = append(assets, a)
		if a.CollectedAt.After(made) {
			made = a.CollectedAt
		}
	}
	return sbom.Write(format, assets, made, version)
}
