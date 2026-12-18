package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/report"
)

type authorizedImage struct{}

func withImage(ctx context.Context, l platform.ImageLink) context.Context {
	return context.WithValue(ctx, authorizedImage{}, l)
}

// The processor has read-only access to an admin-maintained peer volume.
// No path, public key, policy or runtime facts are accepted from HTTP.
func (s *localService) interpret(r *http.Request, p *report.Portfolio, now time.Time) {
	s.research.attach(s.contextRoot, p, now)
	l, linked := r.Context().Value(authorizedImage{}).(platform.ImageLink)
	if linked {
		p.ContextNotice = "No current signed workload review. Runtime context unknown."
		if !l.Current || !now.Before(l.Due) {
			p.ContextNotice = "Historical mapping. Reassess the current deployment."
		} else if root, err := os.OpenRoot(s.contextRoot); err == nil {
			defer root.Close()
			if applyCurrent(root, l, p, now) == nil {
				return
			}
			p.ContextNotice = "Workload evidence missing, expired or inconsistent. Refresh and revalidate."
		}
	}
	p.ExplainAt(now)
}

func applyCurrent(root *os.Root, l platform.ImageLink, p *report.Portfolio, now time.Time) error {
	if !jobID.MatchString(l.ID) || l.Snapshot != p.Digest || !l.Current || !now.Before(l.Due) || l.At.After(now) {
		return os.ErrInvalid
	}
	read := peerReader(root)
	pin, err := read(l.ID+".current", 130)
	if err != nil || len(pin) != 130 || pin[64] != ' ' || pin[129] != '\n' {
		return os.ErrInvalid
	}
	key, err := read("reviewer.pem", 4096)
	if err != nil {
		return err
	}
	raw, err := read(l.ID+".json", 6<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != string(pin[:64]) {
		return os.ErrInvalid
	}
	scope := report.ContextScope{Tenant: "local", Link: l.ID, Registry: l.Registry, Authority: l.Authority,
		Repository: l.Repository, Manifest: l.Image.Digest, Platform: l.Image.Platform, Snapshot: l.Snapshot}
	if err = p.ApplyWorkload(scope, string(pin[65:129]), bytes.NewReader(raw), bytes.NewReader(key), now); err != nil {
		return err
	}
	if l.Due.Before(p.Workload.Until) {
		p.Workload.Until = l.Due
	}
	return nil
}

func peerReader(root *os.Root) func(string, int64) ([]byte, error) {
	return func(name string, limit int64) ([]byte, error) {
		f, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
			return nil, os.ErrInvalid
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(b)) != info.Size() {
			return nil, os.ErrInvalid
		}
		return b, nil
	}
}
