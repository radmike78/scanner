package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

func attestImages(args []string) error {
	fs := flag.NewFlagSet("attest-images", flag.ContinueOnError)
	input := fs.String("input", "", "approved private evidence directory")
	seed := fs.String("seed", "", "separate private Ed25519 seed file")
	key := fs.String("reviewer", "", "independently trusted review public key")
	out := fs.String("output", "", "new private snapshot file (signature uses .sig)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	invalid := errors.New("expected --input DIR --seed FILE --reviewer FILE --output NEWFILE with approved private inputs")
	if fs.NArg() != 0 || *input == "" || *seed == "" || *key == "" || *out == "" {
		return invalid
	}
	for _, path := range []string{*out, *out + ".sig"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("snapshot and signature need new file names")
		}
	}
	root, err := fileguard.LocalRoot(*input, true)
	if err != nil {
		return invalid
	}
	defer root.Close()
	secrets, err := fileguard.LocalRoot(filepath.Dir(*seed), true)
	if err != nil {
		return invalid
	}
	defer secrets.Close()
	sf, n, err := fileguard.LocalFile(secrets, filepath.Base(*seed), ed25519.SeedSize, true)
	if err != nil {
		return invalid
	}
	defer sf.Close()
	var b [ed25519.SeedSize]byte
	defer clear(b[:])
	if _, err = io.ReadFull(sf, b[:]); err != nil || n != ed25519.SeedSize || b == [ed25519.SeedSize]byte{} {
		return invalid
	}
	signer := ed25519.NewKeyFromSeed(b[:])
	defer clear(signer)
	pub, err := fileguard.Read(*key, 4096, false)
	if err != nil {
		return invalid
	}
	files := [4]*os.File{}
	for i, name := range []string{"results.json", "results.sig", "policy.json", "policy.sig"} {
		files[i], _, err = fileguard.LocalFile(root, name, 4<<20, true)
		if err != nil {
			return invalid
		}
		defer files[i].Close()
	}
	open := func(_, engine, kind, pin string) (io.ReadCloser, error) {
		limit := int64(2 << 30)
		if kind == "database" && engine == "grype" {
			// Stat ceiling only. The signed policy bounds actual reads in deriveImageCoverage.
			limit = report.GrypeCeiling
		} else if kind == "database" {
			limit = report.ImageDatabaseLimit
		}
		f, _, err := fileguard.LocalFile(root, pin, limit, true)
		return f, err
	}
	snapshot, sig, err := report.ProduceImageCoverage(report.ProducerInput{Results: files[0], ResultsSignature: files[1], Policy: files[2], PolicySignature: files[3], Reviewer: bytes.NewReader(pub), Signer: signer, Originals: open})
	if err != nil {
		return err
	}
	if err = saveSnapshot(*out, snapshot); err != nil {
		return err
	}
	return saveSnapshot(*out+".sig", sig)
}
