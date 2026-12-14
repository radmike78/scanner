package main

import (
	"context"
	"flag"
	"io"

	"github.com/radmike78/scanner/internal/platform"
)

func recovery(ctx context.Context, args []string, out io.Writer) error {
	var r platform.RecoverySet
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&r.Dump, "dump", "", "private custom-format PostgreSQL dump")
	fs.StringVar(&r.Tenant, "tenant", "", "expected audit tenant")
	fs.StringVar(&r.Audit, "audit", "", "private audit archive")
	fs.StringVar(&r.Checkpoint, "checkpoint", "", "private audit checkpoint")
	var manifest, key, signature, approved string
	verify := args[0] == "verify-recovery"
	if verify {
		fs.StringVar(&manifest, "manifest", "", "private recovery manifest")
		fs.StringVar(&signature, "signature", "", "detached raw Ed25519 signature")
		fs.StringVar(&key, "key", "", "independently provisioned public key")
		fs.StringVar(&approved, "approved-sha256", "", "independently approved recovery manifest SHA-256")
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		if err == flag.ErrHelp {
			fs.SetOutput(out)
			fs.PrintDefaults()
		}
		return failure("invalid offline recovery options")
	}
	if verify {
		return r.Verify(ctx, manifest, signature, key, approved)
	}
	data, err := r.Manifest(ctx)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}
