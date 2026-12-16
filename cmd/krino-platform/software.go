package main

import (
	"context"
	"encoding/json"
	"flag"
	"io"
	"log/slog"
	"time"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/internal/platform"
)

func software(ctx context.Context, args []string, out io.Writer) error {
	op := args[0]
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config := fs.String("config", "", "private database login")
	root := fs.String("job", "", "original file inventory job UUID")
	var keyPath, pin, input, signature string
	var interval int
	var dashboard bool
	if op != "software-context" {
		fs.StringVar(&keyPath, "key", "", "private path to independently trusted reviewer public key")
		fs.StringVar(&pin, "key-sha256", "", "independent SPKI SHA-256 pin")
	}
	if op == "software-watch" {
		fs.StringVar(&input, "input", "", "private approved file review JSON")
		fs.StringVar(&signature, "signature", "", "private Cosign blob bundle")
		fs.IntVar(&interval, "interval", 0, "seconds between reads (30 to 86400), default once")
	}
	if op == "software-status" {
		fs.BoolVar(&dashboard, "dashboard", false, "render offline dashboard")
	}
	if err := fs.Parse(args[1:]); err == flag.ErrHelp {
		fs.SetOutput(out)
		fs.PrintDefaults()
		return err
	} else if err != nil || fs.NArg() != 0 || *root == "" || interval != 0 && (interval < 30 || interval > 86400) {
		return failure("invalid software review options")
	}
	db, err := platform.Open(ctx, *config)
	if err != nil {
		return failure("private software review database login")
	}
	defer db.Close()
	enc := json.NewEncoder(out)
	if op == "software-context" {
		c, err := db.SoftwareContext(ctx, *root)
		if err != nil {
			return failure("original inventory unavailable or update pending")
		}
		return enc.Encode(c)
	}
	pub, err := platform.Private(keyPath, 4096)
	if err != nil || len(pin) != 64 {
		return failure("independent software reviewer key required")
	}
	key := platform.SoftwareAuthority{Public: pub, Pin: pin}
	if op == "software-status" {
		p, err := db.CurrentSoftware(ctx, *root, key)
		if err != nil {
			return failure("latest review pending, failed, expired or unverified")
		}
		if dashboard {
			return console.Render(out, p, console.Session{})
		}
		return p.Write(out, "json")
	}
	if input == "" || signature == "" {
		return failure("private input and signature required")
	}
	apply := func() (platform.SoftwareEvent, error) {
		b, err := platform.Private(input, 1<<20)
		if err != nil {
			return platform.SoftwareEvent{}, err
		}
		sig, err := platform.Private(signature, 4096)
		if err != nil {
			return platform.SoftwareEvent{}, err
		}
		return db.ApplySoftware(ctx, *root, key, b, sig)
	}
	last := ""
	for {
		event, err := apply()
		if err != nil {
			if interval == 0 {
				return failure("software review unavailable, invalid, stale or superseded")
			}
			if ctx.Err() != nil {
				return nil
			}
			slog.Warn("software review not applied, check input, approval, job and database")
			last = ""
		} else if state := event.Job + "/" + event.Status; state != last {
			if err := enc.Encode(event); err != nil {
				return err
			}
			last = state
		}
		if interval == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Duration(interval) * time.Second):
		}
	}
}
