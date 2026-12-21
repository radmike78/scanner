package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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
	return verifyArchive(ctx, dec, r, path, key, digest, stage, nil)
}

// Replay objects from the tenant vault in original order. A comparison never
// takes the worker inventory or scanner reports from a second media source.
func retainedWorker(ctx context.Context, raw []byte, vault string) (map[string][]byte, error) {
	var s struct {
		Assets []struct {
			ID   string      `json:"id"`
			Runs []audit.Run `json:"runs"`
		} `json:"assets"`
	}
	if vault == "" || json.Unmarshal(raw, &s) != nil || len(s.Assets) != 1 || len(s.Assets[0].Runs) == 0 || len(s.Assets[0].Runs) > 4 {
		return nil, invalid
	}
	r := audit.Result{Runs: s.Assets[0].Runs}
	r.Request.Image.Digest = s.Assets[0].ID
	_, tail, _ := strings.Cut(r.Runs[0].Lineage, " policy=")
	r.Request.Policy, tail, _ = strings.Cut(tail, " inventory=")
	r.Inventory, tail, _ = strings.Cut(tail, " expires=")
	r.Inventory = strings.TrimSuffix(r.Inventory, " insufficient_resources")
	r.Expires, _ = time.Parse(time.RFC3339, tail)
	if !audit.Pin.MatchString(r.Request.Policy) || !time.Now().Before(r.Expires) {
		return nil, invalid
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	objects := map[string][]byte{}
	if verifyArchive(ctx, nil, &r, filepath.Join(vault, "store/private", digest), filepath.Join(vault, "keys/key"), digest, "", objects) != nil {
		return nil, invalid
	}
	return objects, nil
}

func verifyArchive(ctx context.Context, dec *jsontext.Decoder, r *audit.Result, path, key, digest, stage string, objects map[string][]byte) error {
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
		var b bytes.Buffer
		var dst io.Writer = h
		if objects != nil {
			dst = io.MultiWriter(h, &b)
		}
		n, e := io.Copy(dst, io.LimitReader(reader, int64(limit)+1))
		if reader.Close() != nil || e != nil || n == 0 || n > int64(limit) || fmt.Sprintf("%x", h.Sum(nil)) != pin {
			return false
		}
		if objects != nil {
			objects[pin] = b.Bytes()
		}
		return true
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
