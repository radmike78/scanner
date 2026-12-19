package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net"
	"net/http"
	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
)

func receiveArchive(ctx context.Context, socket string, s audit.Selection, dst io.Writer, limit int64) error {
	payload, e := json.Marshal(registry.Transfer{Policy: s.Policy, Grant: registry.Grant{Origin: s.Image.Origin, Digest: s.Image.Digest, Platform: s.Image.Platform}})
	if e != nil {
		return invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "POST", "http://transfer/archive", bytes.NewReader(payload))
	if e != nil {
		return invalid
	}
	tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(c, "unix", socket)
	}}
	res, e := tr.RoundTrip(req)
	if e != nil {
		return invalid
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return invalid
	}
	return copyArchive(ctx, dst, res.Body, limit)
}

type archiveWriter struct {
	ctx context.Context
	io.Writer
}

func (w archiveWriter) Write(b []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.Writer.Write(b)
}
func copyArchive(ctx context.Context, dst io.Writer, src io.Reader, limit int64) error {
	n, err := io.Copy(archiveWriter{ctx, dst}, io.LimitReader(src, limit+1))
	if err != nil || n > limit || n == 0 {
		return invalid
	}
	return nil
}
