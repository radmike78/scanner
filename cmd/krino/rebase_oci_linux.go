package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/rebase"
)

var errRebaseWorkspace = errors.New("offline rebase requires separate owner-private input and output roots and a fresh destination")

func rebaseOCI(args []string) error {
	fs := flag.NewFlagSet("rebase-oci", flag.ContinueOnError)
	profilePin := fs.String("profile-sha256", "", "independent administrator pin for a signed v2 resource profile")
	tenant := fs.String("tenant", "", "assigned tenant")
	authority := fs.String("authority", "", "trusted construction authority Ed25519 public key in hex")
	input := fs.String("input", "", "absolute path to private offline approval and image directory")
	output := fs.String("output", "", "absolute path to a new directory under the tenant's private approval ledger")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := hex.DecodeString(*authority)
	if err != nil || len(key) != ed25519.PublicKeySize || fs.NArg() != 0 || *tenant == "" ||
		!filepath.IsAbs(*input) || !filepath.IsAbs(*output) || filepath.Clean(*input) != *input || filepath.Clean(*output) != *output {
		return errors.New("rebase-oci requires --tenant, --authority, --input and --output")
	}
	in, err := fileguard.LocalRoot(*input, true)
	if err != nil {
		return errRebaseWorkspace
	}
	defer in.Close()
	root, err := fileguard.LocalRoot(filepath.Dir(*output), true)
	if err != nil {
		return errRebaseWorkspace
	}
	defer root.Close()
	src, e1 := in.Stat(".")
	dst, e2 := root.Stat(".")
	name := filepath.Base(*output)
	if e1 != nil || e2 != nil || os.SameFile(src, dst) || name[0] == '.' {
		return errRebaseWorkspace
	}
	if _, err := root.Lstat(name); !os.IsNotExist(err) {
		return errRebaseWorkspace
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	profile := rebase.OfflineProfile{Pin: *profilePin}
	archiveLimit := (ocilimits.Policy{}).Archive()
	read := func(file string, limit int64) ([]byte, error) {
		f, size, e := fileguard.LocalFile(in, file, limit, true)
		if e != nil {
			return nil, errRebaseWorkspace
		}
		b, e := io.ReadAll(io.LimitReader(f, size+1))
		if f.Close() != nil || e != nil || int64(len(b)) != size || ctx.Err() != nil {
			return nil, errRebaseWorkspace
		}
		return b, nil
	}
	var data [5][]byte
	for i, file := range []string{"approval.json", "approval.sig", "original.tar", "base.tar", "replacement.tar"} {
		limit := archiveLimit
		if i == 0 {
			limit = 64 << 10
		} else if i == 1 {
			limit = ed25519.SignatureSize
		}
		data[i], err = read(file, limit)
		if err != nil {
			return err
		}
		if i == 1 {
			a, err := rebase.VerifyApproval(*tenant, key, data[0], data[1])
			if err != nil {
				return err
			}
			if _, err := root.Lstat(fmt.Sprintf(".consumed-%x", sha256.Sum256(data[0]))); !os.IsNotExist(err) {
				return errors.New("approval already consumed or private ledger unavailable")
			}
			var end context.CancelFunc
			ctx, end = context.WithDeadline(ctx, a.Expires)
			defer end()
			if profile.Pin != "" {
				profile.Profile, err = read("profile.json", 4096)
				if err != nil {
					return err
				}
			}
			needs, e := profile.NeedsResolution(a)
			if e != nil {
				return e
			}
			if needs {
				profile.Resolution, err = read("resolution.json", 64<<10)
				if err != nil {
					return err
				}
			}
			archiveLimit, err = profile.ArchiveLimit(a)
			if err != nil {
				return err
			}
		}
	}
	archive, review, err := rebase.BuildWithProfile(ctx, *tenant, key, data[0], data[1], data[2], data[3], data[4], profile)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(review, json.Deterministic(true))
	if err != nil || ctx.Err() != nil {
		return errRebaseWorkspace
	}
	// A consumption marker stays in the trusted tenant ledger even when
	// storage fails later. Recovery then requires fresh approval.
	if root.Mkdir(".consumed-"+review.Approval, 0700) != nil || !syncRebaseRoot(root) {
		return errors.New("approval already consumed or private ledger unavailable")
	}
	if root.Mkdir(name, 0700) != nil {
		return errRebaseWorkspace
	}
	dir, err := fileguard.Child(root, name)
	if err != nil {
		return errRebaseWorkspace
	}
	defer dir.Close()
	if profile.Pin != "" {
		before, after := review.InventoryPair()
		if len(before) == 0 || len(after) == 0 || ctx.Err() != nil || !writeRebase(dir, "original.inventory.json", before) || ctx.Err() != nil || !writeRebase(dir, "candidate.inventory.json", after) {
			return errors.New("incomplete inventory output, quarantine the directory")
		}
	}
	// Write the review last. No file is usable until a successful exit.
	if !writeRebase(dir, "candidate.tar", archive) || ctx.Err() != nil || !writeRebase(dir, "review.json", raw) ||
		!syncRebaseRoot(dir) || !syncRebaseRoot(root) || ctx.Err() != nil {
		return errors.New("incomplete rebase output, quarantine the directory")
	}
	return nil
}

func syncRebaseRoot(root *os.Root) bool {
	f, err := root.Open(".")
	if err != nil {
		return false
	}
	return errors.Join(f.Sync(), f.Close()) == nil
}

func writeRebase(root *os.Root, name string, data []byte) bool {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return false
	}
	n, err := f.Write(data)
	return errors.Join(err, f.Sync(), f.Close()) == nil && n == len(data)
}
