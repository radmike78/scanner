package console

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Directory polling is an additional, opt-in restriction on the managed
// listener only. Keep the local pinned file and its emergency cutoffs live.
// The broker can remove a grant but cannot add a person or a role.
type directoryPoll struct {
	client     *http.Client
	url        string
	interval   time.Duration
	leaf       *x509.Certificate
	projection directoryRestrictions
	through    time.Time // protected by projection.mu
}

type pollConfig struct {
	Signed   jsontext.Value `json:"signed_sync"`
	Minimum  int64          `json:"minimum_revision"`
	Endpoint string         `json:"endpoint"`
	Period   int64          `json:"interval_seconds"`
	CA       string         `json:"issuer_ca"`
	Cert     string         `json:"certificate"`
	Key      string         `json:"key"`
}

func (s *service) configurePoll(raw []byte, server *x509.Certificate) error {
	v := s.verifier
	if v == nil || v.directory == nil || v.directory.restrictions == nil || v.directory.restrictions.sync != nil {
		return errConfig
	}
	var c pollConfig
	if json.Unmarshal(raw, &c, json.RejectUnknownMembers(true)) != nil ||
		c.Period < 5 || c.Period > min(v.directory.Age/2, 60) ||
		!issuerURL.MatchString(v.config.Issuer) || strings.HasSuffix(v.config.Issuer, "/") ||
		!strings.HasPrefix(c.Endpoint, v.config.Issuer+"/") || !issuerURL.MatchString(c.Endpoint) ||
		strings.Contains(c.Endpoint, "/.") || len(c.Endpoint) > 512 {
		return errConfig
	}
	stream, err := parseSync(c.Signed)
	if err != nil || c.Minimum < 1 {
		return errConfig
	}
	for _, k := range v.keys {
		if bytes.Equal(k, stream.key) {
			return errConfig
		}
	}
	stream.sequence = c.Minimum - 1
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Hostname() == "127.0.0.1" || s.browser != nil && (c.Endpoint == s.browser.config.Authorize || c.Endpoint == s.browser.config.Token) {
		return errConfig
	}
	cert, err := privateFile(c.Cert, 65536)
	if err != nil {
		return errConfig
	}
	key, err := privateFile(c.Key, 65536)
	if err != nil {
		return errConfig
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || pair.Leaf == nil {
		return errConfig
	}
	leaf := pair.Leaf
	now := time.Now()
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		s.users[hashHex(leaf.RawSubjectPublicKeyInfo)].ws != nil || bytes.Equal(server.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
		s.revoked[hashHex(leaf.Raw)] {
		return errConfig
	}
	client, err := deviceClient(c.CA, pair)
	if err != nil {
		return errConfig
	}
	client.Timeout = 4 * time.Second
	client.Transport.(*http.Transport).DisableKeepAlives = true
	// Copy the accepted startup floor before any service goroutine starts.
	local := v.directory.restrictions

	v.directory.poll = &directoryPoll{client: client, url: c.Endpoint, interval: time.Duration(c.Period) * time.Second, leaf: leaf,
		projection: directoryRestrictions{sync: stream, states: local.states}}
	return nil
}

func (d *directoryPoll) fetch(ctx context.Context) []byte {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	reply, err := d.client.Do(req)
	if err != nil {
		return nil
	}
	defer reply.Body.Close()
	const limit = 256 << 10
	media, _, err := mime.ParseMediaType(reply.Header.Get("Content-Type"))
	if err != nil || reply.StatusCode != http.StatusOK || reply.ContentLength > limit ||
		media != "application/json" || len(reply.Header.Values("Content-Type")) != 1 ||
		len(reply.Header.Values("Content-Encoding")) != 0 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(reply.Body, limit+1))
	if err != nil || len(raw) > limit {
		return nil
	}
	return raw
}

// Only the timer reads the broker. A denial never discards an earlier
// suspension, and a hung or missed refresh has a bounded authorization life.
func (d *directoryPoll) tick(ctx context.Context, policy *directoryPolicy) bool {
	var body []byte
	if now := time.Now(); !now.Before(d.leaf.NotBefore) && now.Before(d.leaf.NotAfter) {
		body = d.fetch(ctx)
	}
	r := &d.projection
	r.mu.Lock()
	defer r.mu.Unlock()
	d.through = time.Time{}
	now := time.Now()
	if len(body) == 0 || ctx.Err() != nil || !r.applySigned(policy, body, hashHex(body), now.Unix()) || !r.persist() {
		return false
	}
	d.through = now.Add(2 * d.interval)
	for _, end := range []time.Time{time.Unix(r.sync.expires, 0), d.leaf.NotAfter} {
		if end.Before(d.through) {
			d.through = end
		}
	}
	return now.Before(d.through)
}

func (d *directoryPoll) allows(subject string, checked int64, saml *samlSession) bool {
	if d == nil {
		return true
	}
	r := &d.projection
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.states[subject]
	now := time.Now()
	return now.Before(d.through) && now.Unix() >= r.sync.issued && state.State == "active" &&
		checked > state.After && (saml == nil || saml.Authenticated > state.After)
}

func (s *service) directoryUntil(user principal) string {
	if user.Subject == "" || s.verifier == nil || s.verifier.directory == nil || s.verifier.directory.poll == nil {
		return ""
	}
	d := s.verifier.directory.poll
	d.projection.mu.Lock()
	defer d.projection.mu.Unlock()
	if !time.Now().Before(d.through) {
		return "Refresh required"
	}
	return d.through.UTC().Format(time.RFC3339)
}

func (s *service) startPoll(ctx context.Context) func() {
	if s.verifier == nil || s.verifier.directory == nil || s.verifier.directory.poll == nil {
		return func() {}
	}
	p := s.verifier.directory
	d := p.poll
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer d.client.CloseIdleConnections()
		t := time.NewTicker(d.interval)
		defer t.Stop()
		for {
			if d.tick(ctx, p) {
				s.event("directory_verified")
			} else {
				s.event("directory_unavailable")
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
		d.projection.mu.Lock()
		d.through = time.Time{}
		d.projection.mu.Unlock()
	}
}
