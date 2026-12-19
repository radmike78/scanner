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
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/radmike78/scanner/internal/ocilimits"
)

const maxArchive = 64 << 20
const oci = "application/vnd.oci.image."

// Origin is public routing information only. No caller-provided URL, tag,
// hostname or path is ever used to make a request.
type Origin struct {
	Index      string `json:"index,omitempty"`
	Registry   string `json:"registry"`
	Authority  string `json:"authority"`
	Repository string `json:"repository"`
}

func (o Origin) Valid() bool {
	return (o.Index == "" || shaID.MatchString(o.Index)) && (Connection{ID: o.Registry, Tenant: "local", Host: o.Authority, Repositories: []string{o.Repository}, Rate: 1, Page: 1, Interval: 60}).Valid()
}

type Grant struct {
	Origin   Origin `json:"origin"`
	Digest   string `json:"digest"`
	Platform string `json:"platform"`
}
type TransferPolicy struct {
	Limits       ocilimits.Policy    `json:"limits,omitzero"`
	BlobHosts    map[string][]string `json:"blob_hosts,omitempty"`
	AuditPin     string              `json:"audit_pin"`
	Expires      time.Time           `json:"expires"`
	Connections  []Connection        `json:"connections"`
	Grants       []Grant             `json:"grants"`
	CacheSeconds int                 `json:"cache_seconds,omitempty"`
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
	limits ocilimits.Policy
	hosts  map[string][]string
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
		!p.Limits.Valid() || !shaID.MatchString("sha256:"+p.AuditPin) || !now.Before(p.Expires) || p.Expires.After(now.Add(24*time.Hour)) ||
		len(p.Connections) == 0 || len(p.Connections) > 16 || len(p.Grants) == 0 || len(p.Grants) > 32 || p.CacheSeconds < 0 || p.CacheSeconds > 300 {
		return nil, badConnection
	}
	relay := &Relay{limits: p.Limits, hosts: p.BlobHosts, policy: p.AuditPin, until: p.Expires, ttl: time.Duration(p.CacheSeconds) * time.Second, busy: make(chan struct{}, 1), grants: map[Grant]Connection{}}
	byID := map[string]Connection{}
	for _, c := range p.Connections {
		if !c.Valid() || c.Tenant != "local" || c.Catalog || byID[c.ID].ID != "" || c.Credential == "" && c.PullSecret == "" {
			return nil, badConnection
		}
		byID[c.ID] = c
	}
	for id, hosts := range p.BlobHosts {
		c, ok := byID[id]
		if !ok || len(hosts) == 0 || len(hosts) > 4 {
			return nil, badConnection
		}
		for i, host := range hosts {
			if strings.Contains(host, "*") || host == c.Host || slices.Contains(hosts[:i], host) || !(Origin{Registry: id, Authority: host, Repository: c.Repositories[0]}).Valid() {
				return nil, badConnection
			}
		}
	}
	for _, g := range p.Grants {
		c, ok := byID[g.Origin.Registry]
		if !ok || !g.Origin.Valid() || c.Host != g.Origin.Authority || !slices.Contains(c.Repositories, g.Origin.Repository) || !shaID.MatchString(g.Digest) || !slices.Contains([]string{"linux/amd64", "linux/arm64", "linux/arm64/v8"}, g.Platform) || relay.grants[g].ID != "" {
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
	// Spool only under the relay's private, bounded tmpfs. Unlink on
	// creation so cancellation and process loss cannot strand an archive.
	file, err := os.CreateTemp("", "transfer-")
	if err != nil {
		w.WriteHeader(503)
		return
	}
	defer file.Close()
	if os.Remove(file.Name()) != nil {
		w.WriteHeader(503)
		return
	}
	e = s.download(ctx, client, t.Grant, file)
	s.next = client.next
	if e != nil || ctx.Err() != nil {
		s.cache.Store(nil)
		w.WriteHeader(502)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		w.WriteHeader(502)
		return
	}
	_, _ = io.Copy(w, file)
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
func (s *Relay) download(ctx context.Context, c *receiver, g Grant, file *os.File) error {
	base := "/v2/" + g.Origin.Repository
	var size int64
	var media string
	if g.Origin.Index != "" {
		index, h, state := c.get(ctx, base+"/manifests/"+g.Origin.Index)
		if state != "" || !verified(index, h, g.Origin.Index) {
			return badConnection
		}
		size, media = selectManifest(index, g)
		if size == 0 {
			return badConnection
		}
	}
	raw, h, state := c.get(ctx, base+"/manifests/"+g.Digest)
	var m struct {
		Annotations map[string]string `json:"annotations,omitempty"`
		Version     int               `json:"schemaVersion"`
		Media       string            `json:"mediaType"`
		Config      transferBlob      `json:"config"`
		Layers      []transferBlob    `json:"layers"`
	}
	if state != "" || len(raw) > 256<<10 || !verified(raw, h, g.Digest) || json.Unmarshal(raw, &m, json.RejectUnknownMembers(true)) != nil || m.Version != 2 || size != 0 && (int64(len(raw)) != size || media != m.Media) || ocilimits.Config(m.Media) == "" || m.Config.Media != ocilimits.Config(m.Media) || m.Config.Size > 256<<10 || len(m.Layers) == 0 || len(m.Layers) > s.limits.Count() {
		return badConnection
	}
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": oci + "index.v1+json", "manifests": []transferBlob{{m.Media, g.Digest, int64(len(raw))}}}, json.Deterministic(true))
	if err != nil {
		return badConnection
	}
	layout := []byte(`{"imageLayoutVersion":"1.0.0"}`)
	padded := func(n int64) int64 { return 512 + ((n+511)/512)*512 }
	total := int64(1024) + padded(int64(len(index))) + padded(int64(len(layout))) + padded(int64(len(raw)))
	seen := map[string]bool{g.Digest: true}
	blobs := append([]transferBlob{m.Config}, m.Layers...)
	for i, d := range blobs {
		if !shaID.MatchString(d.Digest) || seen[d.Digest] || d.Size < 1 || d.Size > s.limits.Archive() || i > 0 && !ocilimits.Layer(m.Media, d.Media) {
			return badConnection
		}
		seen[d.Digest] = true
		total += padded(d.Size)
	}
	if total > s.limits.Archive() {
		return badConnection
	}
	tw := tar.NewWriter(file)
	header := func(name string, n int64) error {
		return tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: n, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR})
	}
	write := func(name string, data []byte) bool {
		if header(name, int64(len(data))) != nil {
			return false
		}
		_, e := tw.Write(data)
		return e == nil
	}
	path := func(d string) string { return "blobs/sha256/" + strings.TrimPrefix(d, "sha256:") }
	if !write("oci-layout", layout) || !write("index.json", index) || !write(path(g.Digest), raw) {
		return badConnection
	}
	credentials, err := json.Marshal(c.auth)
	if err != nil {
		return badConnection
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
		if header(path(d.Digest), d.Size) != nil {
			return badConnection
		}
		sum := sha256.New()
		var buf bytes.Buffer
		dst := io.MultiWriter(tw, sum)
		if i == 0 || s.ttl > 0 && d.Size <= 8<<20 {
			dst = io.MultiWriter(dst, &buf)
		}
		_, h, status := c.request(ctx, base+"/blobs/"+d.Digest, d.Size, old, s.hosts[g.Origin.Registry], dst)
		if status != "" || fmt.Sprintf("sha256:%x", sum.Sum(nil)) != d.Digest || h.Get("Docker-Content-Digest") != "" && h.Get("Docker-Content-Digest") != d.Digest {
			return badConnection
		}
		b := buf.Bytes()
		if i == 0 {
			var cfg platformInfo
			if json.Unmarshal(b, &cfg) != nil || !platformID.MatchString(cfg.Arch) || cfg.OS != "linux" {
				return badConnection
			}
			platform := cfg.OS + "/" + cfg.Arch
			if cfg.Variant != "" {
				platform += "/" + cfg.Variant
			}
			if platform != g.Platform {
				return badConnection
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
	if tw.Close() != nil {
		return badConnection
	}
	if n, e := file.Seek(0, io.SeekCurrent); e != nil || n != total {
		return badConnection
	}
	return nil
}

// A parent index is an additional constraint. Never infer a platform
// from a tag or let a manifest list replace the pinned child identity.
func selectManifest(raw []byte, g Grant) (int64, string) {
	var idx struct {
		Version   int    `json:"schemaVersion"`
		Media     string `json:"mediaType"`
		Manifests []struct {
			Digest      string            `json:"digest"`
			Size        int64             `json:"size"`
			Media       string            `json:"mediaType"`
			Platform    platformInfo      `json:"platform"`
			Annotations map[string]string `json:"annotations,omitempty"`
		} `json:"manifests"`
		Annotations map[string]string `json:"annotations,omitempty"`
	}
	if len(raw) > 256<<10 || json.Unmarshal(raw, &idx, json.RejectUnknownMembers(true)) != nil || idx.Version != 2 || len(idx.Manifests) > 16 || idx.Media != oci+"index.v1+json" && idx.Media != "application/vnd.docker.distribution.manifest.list.v2+json" {
		return 0, ""
	}
	var size int64
	var media string
	for _, d := range idx.Manifests {
		if d.Digest != g.Digest {
			continue
		}
		platform := d.Platform.OS + "/" + d.Platform.Arch
		if d.Platform.Variant != "" {
			platform += "/" + d.Platform.Variant
		}
		if size != 0 || d.Size <= 0 || d.Size > 256<<10 || platform != g.Platform || ocilimits.Config(d.Media) == "" {
			return 0, ""
		}
		size, media = d.Size, d.Media
	}
	return size, media
}
