package kube

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"time"
)

// CanaryCheck is part of both approval messages. The exact disposable
// loopback service must return distinct, known response bodies at /readyz.
// No API credentials or application values cross this interface.
type CanaryCheck struct {
	Server      string `json:"server"`
	Certificate string `json:"certificate_sha256"`
	Baseline    string `json:"baseline_sha256"`
	Candidate   string `json:"candidate_sha256"`
}

func (a RolloutAuthority) checkValid() bool {
	h := a.Check
	if h == nil {
		return true
	}
	return loopbackServer(h.Server) && h.Server != a.Server && hexPin.MatchString(h.Certificate) && hexPin.MatchString(h.Baseline) && hexPin.MatchString(h.Candidate) && h.Candidate != h.Baseline
}

func (c *rolloutClient) applicationCheck(ctx context.Context, expected string) bool {
	h := c.a.Check
	if h == nil {
		return false
	}
	// A fixed 5-second cap includes TLS negotiation, headers and body.
	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{MaxResponseHeaderBytes: 8192, DisableCompression: true, DisableKeepAlives: true, TLSClientConfig: &tls.Config{
			RootCAs: c.appCA, MinVersion: tls.VersionTLS12,
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.VerifiedChains) == 0 || checksum(s.PeerCertificates[0].Raw) != h.Certificate {
					return trialDenied
				}
				return nil
			},
		}}}
	req, err := http.NewRequestWithContext(ctx, "GET", h.Server+"/readyz", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	return err == nil && len(raw) > 0 && len(raw) <= 8192 && checksum(raw) == expected
}

func applicationTrust(cfg RolloutConfig) (*x509.CertPool, error) {
	if cfg.Authority.Check == nil && len(cfg.ApplicationCA) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if cfg.Authority.Check == nil || len(cfg.ApplicationCA) > 65536 || !pool.AppendCertsFromPEM(cfg.ApplicationCA) {
		return nil, trialDenied
	}
	return pool, nil
}
