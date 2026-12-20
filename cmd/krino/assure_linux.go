package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"io"
	"os"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/report"
)

// A private, offline assessment worker. The lab installer must never have
// this account's verification keys, seed or output directory.
func assureImages(args []string) error {
	fs := flag.NewFlagSet("assure-images", flag.ContinueOnError)
	before := fs.String("before", "", "private baseline evidence")
	after := fs.String("after", "", "private candidate evidence")
	authority := fs.String("authority", "", "independent assessment authority")
	out := fs.String("output", "", "new private receipt filename")
	if err := fs.Parse(args); err != nil {
		return err
	}
	invalid := errors.New("expected separate private baseline, candidate and verification authority directories and a new output filename")
	if fs.NArg() != 0 || *before == "" || *after == "" || *authority == "" || *out == "" {
		return invalid
	}
	for _, path := range []string{*out, *out + ".sig"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return invalid
		}
	}
	var files []io.Closer
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	var dirs []os.FileInfo
	open := func(path string, names ...string) (*os.Root, []io.Reader, error) {
		root, err := fileguard.LocalRoot(path, true)
		if err != nil {
			return nil, nil, invalid
		}
		files = append(files, root)
		info, err := root.Stat(".")
		if err != nil {
			return nil, nil, invalid
		}
		for _, dir := range dirs {
			if os.SameFile(dir, info) {
				return nil, nil, invalid
			}
		}
		dirs = append(dirs, info)
		var readers []io.Reader
		for _, name := range names {
			f, _, err := fileguard.LocalFile(root, name, 4<<20, true)
			if err != nil {
				return nil, nil, invalid
			}
			files = append(files, f)
			readers = append(readers, f)
		}
		return root, readers, nil
	}
	var trials [2]report.ImageTrial
	for i, path := range []string{*before, *after} {
		root, docs, err := open(path, "results.json", "results.sig", "policy.json", "policy.sig", "snapshot", "snapshot.sig")
		if err != nil {
			return invalid
		}
		trials[i] = report.ImageTrial{Results: docs[0], ResultsSignature: docs[1], Policy: docs[2], PolicySignature: docs[3], Snapshot: docs[4], Signature: docs[5],
			Originals: func(_, engine, kind, pin string) (io.ReadCloser, error) {
				limit := int64(2 << 30)
				if kind == "database" && engine == "grype" {
					// Stat ceiling only. The signed policy bounds actual reads in deriveImageCoverage.
					limit = report.GrypeCeiling
				} else if kind == "database" {
					limit = report.ImageDatabaseLimit
				}
				f, _, err := fileguard.LocalFile(root, pin, limit, true)
				return f, err
			}}
	}
	root, docs, err := open(*authority, "change.json", "change.sig", "producer.pem", "reviewer.pem")
	if err != nil {
		return invalid
	}
	f, n, err := fileguard.LocalFile(root, "assessor.seed", 32, true)
	if err != nil {
		return invalid
	}
	defer f.Close()
	var seed [32]byte
	defer clear(seed[:])
	if _, err = io.ReadFull(f, seed[:]); err != nil || n != 32 || seed == [32]byte{} {
		return invalid
	}
	signer := ed25519.NewKeyFromSeed(seed[:])
	defer clear(signer)
	data, sig, blocked, err := report.AssessImageChange(trials[0], trials[1], docs[0], docs[1], docs[2], docs[3], signer)
	if err != nil {
		return err
	}
	if err = saveSnapshot(*out, data); err != nil {
		return err
	}
	if err = saveSnapshot(*out+".sig", sig); err != nil {
		return err
	}
	if blocked {
		return errors.New("image comparison blocked, inspect the signed holds")
	}
	return nil
}
