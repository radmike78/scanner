package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net"
	"net/http"
	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
	"github.com/radmike78/scanner/pkg/registry"
)

func receiveArchive(ctx context.Context, socket string, s audit.Selection) ([]byte, error) {
	payload, e := json.Marshal(registry.Transfer{Policy: s.Policy, Grant: registry.Grant{Origin: s.Image.Origin, Digest: s.Image.Digest, Platform: s.Image.Platform}})
	if e != nil {
		return nil, invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 55*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "POST", "http://transfer/archive", bytes.NewReader(payload))
	if e != nil {
		return nil, invalid
	}
	tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 4096, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(c, "unix", socket)
	}}
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, invalid
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, invalid
	}
	return bounded(res.Body, 64<<20)
}
