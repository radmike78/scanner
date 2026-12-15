package main

import (
	"encoding/json/v2"
	"errors"
	"flag"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
)

// Produce an inventory only. Do not emit credentials, labels or commands.
func inventoryOCI(args []string) error {
	fs := flag.NewFlagSet("inventory-oci", flag.ContinueOnError)
	path := fs.String("input", "", "bounded Linux OCI archive")
	layout := fs.String("layout", "", "Linux local OCI layout directory (instead of --input)")
	platform := fs.String("platform", "linux/amd64", "linux/amd64, linux/arm64 or linux/arm64/v8")
	digest := fs.String("manifest", "", "independently approved sha256 manifest digest")
	out := fs.String("output", "", "new private inventory file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*path == "") == (*layout == "") || *digest == "" || *out == "" || fs.NArg() != 0 {
		return errors.New("inventory-oci requires exactly one of --input or --layout, plus --manifest and --output")
	}
	var a *asset.Asset
	var err error
	if *layout != "" {
		a, _, err = collect.OfflineDirectory(*layout, *digest, *platform, 64<<20)
	} else {
		f, e := regularInput(*path)
		if e != nil {
			return e
		}
		defer f.Close()
		a, _, err = collect.OfflineInventory(f, *digest, *platform, 64<<20)
	}
	if err != nil {
		return err
	}
	a.Config = nil
	a.User = ""
	a.Binaries = nil
	raw, err := json.Marshal(a, json.Deterministic(true))
	if err != nil || len(raw) > 16<<20 {
		return errors.New("invalid or oversized inventory")
	}
	if err = saveSnapshot(*out, raw); err != nil {
		return err
	}
	if a.Partial || len(a.Gaps) > 0 {
		return errors.New("incomplete inventory saved for review")
	}
	return nil
}
