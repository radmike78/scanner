package main

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/radmike78/scanner/internal/evidencebatch"
	"github.com/radmike78/scanner/internal/fileguard"
	audit "github.com/radmike78/scanner/internal/imageaudit"
)

// The local processor is the only writer. Keys never enter the relay,
// scanners, web server, job request or permanent evidence volume.
func retain(ctx context.Context, dec *jsontext.Decoder, r *audit.Result, snapshot []byte, dir, key string) error {
	root, e := fileguard.LocalRoot(dir, true)
	if e != nil {
		return invalid
	}
	defer root.Close()
	entries, e := root.Open(".")
	if e != nil {
		return invalid
	}
	defer entries.Close()
	names, e := entries.Readdirnames(32)
	if e != nil && e != io.EOF || len(names) >= 32 {
		return invalid
	}
	stage, e := os.MkdirTemp("", "originals-")
	if e != nil {
		return invalid
	}
	defer os.RemoveAll(stage)
	digest := fmt.Sprintf("%x", sha256.Sum256(snapshot))
	path := filepath.Join(dir, digest)
	// Publish only complete authenticated captures and immediately replay
	// every object. Original bytes are never treated as independent coverage.
	if e = archivePass(ctx, dec, r, path, key, digest, stage); e != nil {
		return invalid
	}
	return archivePass(ctx, nil, r, path, key, digest, "")
}

func archivePass(ctx context.Context, dec *jsontext.Decoder, r *audit.Result, path, key, digest, stage string) error {
	a, e := evidencebatch.OpenArchive(path, key, "local", stage, digest, r.Request.Policy)
	if e != nil {
		return invalid
	}
	defer a.Close()
	object := func(engine, kind, pin string, limit int) bool {
		if ctx.Err() != nil || !audit.Pin.MatchString(pin) {
			return false
		}
		if dec != nil {
			var b []byte
			if json.UnmarshalDecode(dec, &b) != nil || len(b) == 0 || len(b) > limit || fmt.Sprintf("%x", sha256.Sum256(b)) != pin {
				return false
			}
			if os.WriteFile(filepath.Join(stage, pin), b, 0600) != nil {
				return false
			}
		}
		reader, e := a.Original(r.Request.Image.Digest, engine, kind, pin)
		if e != nil {
			return false
		}
		h := sha256.New()
		_, e = io.Copy(h, reader)
		return reader.Close() == nil && e == nil && fmt.Sprintf("%x", h.Sum(nil)) == pin
	}
	if !object("shared", "inventory", r.Inventory, 4<<20) {
		return invalid
	}
	for _, run := range r.Runs {
		if run.Status == "partial" && !object(run.Engine, "report", run.Source, 1<<20) {
			return invalid
		}
	}
	if dec != nil {
		if _, e := dec.ReadToken(); e != io.EOF {
			return invalid
		}
	}
	if ctx.Err() != nil || !time.Now().Before(r.Expires) {
		return invalid
	}
	return a.Finish(r.Expires)
}
