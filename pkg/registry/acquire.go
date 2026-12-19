package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const maxArchive = 64 << 20
const oci = "application/vnd.oci.image."

// Origin is public routing information only. No caller-provided URL, tag,
// hostname or path is ever used to make a request.
type Origin struct {
	Registry   string `json:"registry"`
	Authority  string `json:"authority"`
	Repository string `json:"repository"`
}

func (o Origin) Valid() bool {
	return (Connection{ID: o.Registry, Tenant: "local", Host: o.Authority, Repositories: []string{o.Repository}, Rate: 1, Page: 1, Interval: 60}).Valid()
}

type Grant struct {
	Origin   Origin `json:"origin"`
	Digest   string `json:"digest"`
	Platform string `json:"platform"`
}
type TransferPolicy struct {
	AuditPin     string       `json:"audit_pin"`
	Expires      time.Time    `json:"expires"`
	Connections  []Connection `json:"connections"`
	Grants       []Grant      `json:"grants"`
	CacheSeconds int          `json:"cache_seconds,omitempty"`
}
type cachedLayer struct {
	digest, etag string
	data         []byte
	until        time.Time
	origin       Origin
	auth         [32]byte
}

// One private relay per local evaluation. Serialize transfers and keep at
// most one small layer in RAM. Cache hits require a fresh authenticated
// conditional request, including after a change to registry access.
type Relay struct {
	policy string
	until  time.Time
	grants map[Grant]Connection
	ttl    time.Duration
	busy   chan struct{}
	cache  atomic.Pointer[cachedLayer]
	timer  *time.Timer
	next   time.Time
}

func NewRelay(raw []byte, pin string, now time.Time) (*Relay, error) {
	var p TransferPolicy
	if len(raw) > 64<<10 || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin || json.Unmarshal(raw, &p, json.RejectUnknownMembers(true)) != nil ||
		!shaID.MatchString("sha256:"+p.AuditPin) || !now.Before(p.Expires) || p.Expires.After(now.Add(24*time.Hour)) ||
		len(p.Connections) == 0 || len(p.Connections) > 16 || len(p.Grants) == 0 || len(p.Grants) > 32 || p.CacheSeconds < 0 || p.CacheSeconds > 300 {
		return nil, badConnection
	}
	relay := &Relay{policy: p.AuditPin, until: p.Expires, ttl: time.Duration(p.CacheSeconds) * time.Second, busy: make(chan struct{}, 1), grants: map[Grant]Connection{}}
	byID := map[string]Connection{}
	for _, c := range p.Connections {
		if !c.Valid() || c.Tenant != "local" || c.Catalog || byID[c.ID].ID != "" || c.Credential == "" && c.PullSecret == "" {
			return nil, badConnection
		}
		byID[c.ID] = c
	}
	for _, g := range p.Grants {
		c, ok := byID[g.Origin.Registry]
		if !ok || c.Host != g.Origin.Authority || !slices.Contains(c.Repositories, g.Origin.Repository) || !shaID.MatchString(g.Digest) || !slices.Contains([]string{"linux/amd64", "linux/arm64", "linux/arm64/v8"}, g.Platform) || relay.grants[g].ID != "" {
			return nil, badConnection
		}
		relay.grants[g] = c
	}
	return relay, nil
}

type Transfer struct {
	Policy string `json:"policy"`
	Grant  Grant  `json:"grant"`
}

const RelaySocket = "/relay/private/transfer.sock"

func (s *Relay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.RequestURI() != "/archive" || !time.Now().Before(s.until) {
		w.WriteHeader(403)
		return
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		w.WriteHeader(429)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	var t Transfer
	if err != nil || json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)) != nil || t.Policy != s.policy {
		w.WriteHeader(403)
		return
	}
	c, ok := s.grants[t.Grant]
	if !ok {
		w.WriteHeader(403)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(50*time.Second), s.until))
	defer cancel()
	client, e := c.connect()
	if e != nil {
		w.WriteHeader(403)
		return
	}
	defer client.client.CloseIdleConnections()
	client.next = s.next
	data, e := s.download(ctx, client, t.Grant)
	s.next = client.next
	if e != nil || ctx.Err() != nil {
		s.cache.Store(nil)
		w.WriteHeader(502)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

type transferBlob struct {
	Media  string `json:"mediaType"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

func verified(b []byte, h http.Header, digest string) bool {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) == digest && (h.Get("Docker-Content-Digest") == "" || h.Get("Docker-Content-Digest") == digest)
}
func (s *Relay) download(ctx context.Context, c *receiver, g Grant) ([]byte, error) {
	base := "/v2/" + g.Origin.Repository
	raw, h, state := c.get(ctx, base+"/manifests/"+g.Digest)
	var m struct {
		Version int            `json:"schemaVersion"`
		Media   string         `json:"mediaType"`
		Config  transferBlob   `json:"config"`
		Layers  []transferBlob `json:"layers"`
	}
	if state != "" || len(raw) > 256<<10 || !verified(raw, h, g.Digest) || json.Unmarshal(raw, &m, json.RejectUnknownMembers(true)) != nil || m.Version != 2 || m.Media != oci+"manifest.v1+json" || m.Config.Media != oci+"config.v1+json" || m.Config.Size > 256<<10 || len(m.Layers) == 0 || len(m.Layers) > 16 {
		return nil, badConnection
	}
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": oci + "index.v1+json", "manifests": []transferBlob{{m.Media, g.Digest, int64(len(raw))}}}, json.Deterministic(true))
	if err != nil {
		return nil, badConnection
	}
	layout := []byte(`{"imageLayoutVersion":"1.0.0"}`)
	padded := func(n int64) int64 { return 512 + ((n+511)/512)*512 }
	total := int64(1024) + padded(int64(len(index))) + padded(int64(len(layout))) + padded(int64(len(raw)))
	seen := map[string]bool{g.Digest: true}
	blobs := append([]transferBlob{m.Config}, m.Layers...)
	for i, d := range blobs {
		if !shaID.MatchString(d.Digest) || seen[d.Digest] || d.Size < 1 || d.Size > maxArchive || i > 0 && d.Media != oci+"layer.v1.tar" && d.Media != oci+"layer.v1.tar+gzip" {
			return nil, badConnection
		}
		seen[d.Digest] = true
		total += padded(d.Size)
	}
	if total > maxArchive {
		return nil, badConnection
	}
	var buf bytes.Buffer
	buf.Grow(int(total))
	tw := tar.NewWriter(&buf)
	write := func(name string, data []byte) bool {
		if tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}) != nil {
			return false
		}
		_, e := tw.Write(data)
		return e == nil
	}
	path := func(d string) string { return "blobs/sha256/" + strings.TrimPrefix(d, "sha256:") }
	if !write("oci-layout", layout) || !write("index.json", index) || !write(path(g.Digest), raw) {
		return nil, badConnection
	}
	credentials, err := json.Marshal(c.auth)
	if err != nil {
		return nil, badConnection
	}
	fingerprint := sha256.Sum256(credentials)
	clear(credentials)
	for i, d := range blobs {
		old := s.cache.Load()
		if old != nil && (old.origin != g.Origin || old.auth != fingerprint || !time.Now().Before(old.until)) {
			s.cache.Store(nil)
			old = nil
		}
		if i == 0 || old != nil && old.digest != d.Digest {
			old = nil
		}
		b, h, status := c.request(ctx, base+"/blobs/"+d.Digest, d.Size, old)
		if status != "" || int64(len(b)) != d.Size || !verified(b, h, d.Digest) || !write(path(d.Digest), b) {
			return nil, badConnection
		}
		if i == 0 {
			var cfg platformInfo
			if json.Unmarshal(b, &cfg) != nil || !platformID.MatchString(cfg.Arch) || cfg.OS != "linux" {
				return nil, badConnection
			}
			platform := cfg.OS + "/" + cfg.Arch
			if cfg.Variant != "" {
				platform += "/" + cfg.Variant
			}
			if platform != g.Platform {
				return nil, badConnection
			}
		} else if tag := h.Get("ETag"); old == nil && s.ttl > 0 && d.Size <= 8<<20 && tag == "\""+d.Digest+"\"" {
			if s.timer != nil {
				s.timer.Stop()
			}
			entry := &cachedLayer{d.Digest, tag, b, minTime(time.Now().Add(s.ttl), s.until), g.Origin, fingerprint}
			s.cache.Store(entry)
			s.timer = time.AfterFunc(time.Until(entry.until), func() { s.cache.CompareAndSwap(entry, nil) })
		}
	}
	if tw.Close() != nil || int64(buf.Len()) != total {
		return nil, badConnection
	}
	return buf.Bytes(), nil
}
