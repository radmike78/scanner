package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/ocilimits"
)

func TestRelayBoundary(t *testing.T) {
	encode := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	pin := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	config := []byte(`{"os":"linux","architecture":"amd64"}`)
	layer := []byte("inert transport test")
	descriptor := func(kind string, b []byte) transferBlob {
		return transferBlob{oci + kind, "sha256:" + pin(b), int64(len(b))}
	}
	cfg, blob := descriptor("config.v1+json", config), descriptor("layer.v1.tar", layer)
	manifest := func(d transferBlob) []byte {
		return encode(map[string]any{"schemaVersion": 2, "mediaType": oci + "manifest.v1+json", "config": cfg, "layers": []transferBlob{d}})
	}
	doc := manifest(blob)
	dc, dl := cfg, blob
	dc.Media = ocilimits.DockerConfig
	dl.Media = ocilimits.DockerLayer
	dockerDoc := encode(map[string]any{"schemaVersion": 2, "mediaType": ocilimits.DockerManifest, "config": dc, "layers": []transferBlob{dl}})
	child := "sha256:" + pin(dockerDoc)
	index := encode(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json", "manifests": []any{
		map[string]any{"size": len(dockerDoc), "digest": child, "mediaType": ocilimits.DockerManifest, "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		map[string]any{"size": len(doc), "digest": "sha256:" + pin(doc), "mediaType": ocilimits.DockerManifest, "platform": map[string]string{"os": "linux", "architecture": "arm64"}},
	}})
	parent := "sha256:" + pin(index)
	huge := blob
	huge.Size = maxArchive
	oversized := manifest(huge)
	digest := "sha256:" + pin(doc)
	const base = "/v2/lab/inert/"
	var calls, conditional atomic.Int32
	var mode atomic.Value
	mode.Store("")
	var visits atomic.Int32
	store := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visits.Add(1)
		if r.RequestURI != "/object?test=1" || r.Method != "GET" {
			t.Error("unexpected object request")
		}
		for _, key := range []string{"Authorization", "Cookie", "Referer", "If-None-Match"} {
			if r.Header.Get(key) != "" {
				t.Error("leaked", key)
			}
		}
		if mode.Load() == "chain" {
			http.Redirect(w, r, "/other", 302)
			return
		}
		w.Write(layer)
	}))
	defer store.Close()
	started := make(chan struct{})
	stopped := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		u, p, ok := r.BasicAuth()
		if r.Method != "GET" || !ok || u != "reader" || p != "first" && p != "rotated" || mode.Load() == "revoked" {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case base + "manifests/" + parent:
			if mode.Load() == "index-swap" {
				w.Write(doc)
				return
			}
			w.Write(index)
		case base + "manifests/" + child:
			w.Write(dockerDoc)
		case base + "manifests/" + digest:
			switch mode.Load() {
			case "hang":
				close(started)
				<-r.Context().Done()
				close(stopped)
				return
			case "redirect":
				http.Redirect(w, r, "/forbidden", 302)
				return
			case "tamper":
				w.Write([]byte("other"))
				return
			}
			w.Write(doc)
		case base + "manifests/sha256:" + pin(oversized):
			w.Write(oversized)
		case base + "blobs/" + cfg.Digest:
			w.Write(config)
		case base + "blobs/" + blob.Digest:
			switch mode.Load() {
			case "object", "chain":
				http.Redirect(w, r, store.URL+"/object?test=1", 307)
				return
			case "insecure":
				http.Redirect(w, r, strings.Replace(store.URL, "https:", "http:", 1)+"/object", 302)
				return
			case "limited":
				w.WriteHeader(429)
				return
			case "short":
				w.Write(layer[:2])
				return
			}
			if mode.Load() == "changed" {
				w.Write(bytes.Repeat([]byte{0}, len(layer)))
				return
			}
			tag := "\"" + blob.Digest + "\""
			w.Header().Set("ETag", tag)
			if r.Header.Get("If-None-Match") == tag {
				conditional.Add(1)
				w.WriteHeader(304)
				return
			}
			w.Write(layer)
		default:
			t.Error("unexpected path")
			w.WriteHeader(403)
		}
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if e := os.WriteFile(dir+"/"+name, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	rotate := func(password string) {
		write("credential", encode(credential{Host: host, Username: "reader", Password: password}))
	}
	rotate("first")
	c := Connection{Tenant: "local", ID: "testing", Host: host, Repositories: []string{"lab/inert"}, Rate: 50, Page: 2, Interval: 60, CA: dir + "/ca", Credential: dir + "/credential"}
	g := Grant{Origin: Origin{Registry: "testing", Authority: host, Repository: "lab/inert"}, Digest: digest, Platform: "linux/amd64"}
	big, other := g, g
	big.Digest = "sha256:" + pin(oversized)
	other.Platform = "linux/arm64"
	indexed := g
	indexed.Digest = child
	indexed.Origin.Index = parent
	policy := TransferPolicy{AuditPin: pin(layer), Expires: time.Now().UTC().Add(time.Hour), Connections: []Connection{c}, Grants: []Grant{g, other, big, indexed}, CacheSeconds: 60}
	b := encode(policy)
	srv, e := NewRelay(b, pin(b), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewRelay(b, pin(config), time.Now()); e == nil {
		t.Fatal("policy substitution")
	}
	for i, change := range []func(*TransferPolicy){
		func(p *TransferPolicy) { p.Connections[0].Catalog = true },
		func(p *TransferPolicy) { p.Connections[0].Tenant = "other" },
		func(p *TransferPolicy) { p.Connections[0].Credential = "" },
		func(p *TransferPolicy) { p.Connections[0].Repositories = []string{"lab"} },
		func(p *TransferPolicy) { p.Expires = time.Now().Add(-time.Second) },
		func(p *TransferPolicy) { p.BlobHosts = map[string][]string{"testing": {"*.invalid"}} },
		func(p *TransferPolicy) { p.BlobHosts = map[string][]string{"testing": {host}} },
		func(p *TransferPolicy) { p.Limits.ArchiveMiB = 193 },
		func(p *TransferPolicy) { p.Limits.Layers = 65 },
		func(p *TransferPolicy) { p.Limits.ExpandedMiB = 385 },
		func(p *TransferPolicy) { p.CacheSeconds = 301 },
	} {
		var v TransferPolicy
		if e := json.Unmarshal(b, &v); e != nil {
			t.Fatal(e)
		}
		change(&v)
		data := encode(v)
		if _, e := NewRelay(data, pin(data), time.Now()); e == nil {
			t.Error("invalid policy", i)
		}
	}
	req := Transfer{policy.AuditPin, g}
	run := func(ctx context.Context, q Transfer, expect int) []byte {
		r := httptest.NewRequestWithContext(ctx, "POST", "/archive", bytes.NewReader(encode(q)))
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != expect || expect != 200 && w.Body.Len() > 0 {
			t.Errorf("status %d expected %d", w.Code, expect)
		}
		return w.Body.Bytes()
	}
	ctx := t.Context()
	for _, change := range []func(*Transfer){
		func(q *Transfer) { q.Grant.Origin.Index = digest },
		func(q *Transfer) { q.Policy = pin(config) }, func(q *Transfer) { q.Grant.Digest = "sha256:" + pin(config) },
		func(q *Transfer) { q.Grant.Origin.Repository = "other" }, func(q *Transfer) { q.Grant.Origin.Authority = "example.org" },
	} {
		q := req
		change(&q)
		run(ctx, q, 403)
	}
	if calls.Load() != 0 {
		t.Fatal("ungranted request")
	}
	archive := run(ctx, req, 200)
	tr := tar.NewReader(bytes.NewReader(archive))
	count := 0
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		raw, e := io.ReadAll(tr)
		if e != nil || h.Mode != 0600 || strings.HasPrefix(h.Name, "blobs/") && h.Name != "blobs/sha256/"+pin(raw) {
			t.Fatal("invalid archive")
		}
		count++
	}
	if count != 5 || !bytes.Equal(archive, run(ctx, req, 200)) || conditional.Load() != 1 {
		t.Fatal("revalidation")
	}
	rotate("rotated")
	run(ctx, req, 200)
	if conditional.Load() != 1 {
		t.Fatal("cache survived rotation")
	}
	mode.Store("revoked")
	run(ctx, req, 502)
	mode.Store("")
	rotate("denied")
	run(ctx, req, 502)
	rotate("rotated")
	before := calls.Load()
	run(ctx, Transfer{policy.AuditPin, big}, 502)
	if calls.Load() != before+1 {
		t.Fatal("downloaded oversized layer")
	}
	run(ctx, Transfer{policy.AuditPin, other}, 502)
	for _, m := range []string{"redirect", "tamper", "changed"} {
		mode.Store(m)
		run(ctx, req, 502)
	}
	mode.Store("")
	multi := Transfer{policy.AuditPin, indexed}
	if !bytes.Contains(run(ctx, multi, 200), dockerDoc) {
		t.Fatal("missing original manifest")
	}
	mode.Store("index-swap")
	run(ctx, multi, 502)
	mode.Store("object")
	run(ctx, req, 502)
	if visits.Load() != 0 {
		t.Fatal("unapproved host")
	}
	policy.BlobHosts = map[string][]string{"testing": {strings.TrimPrefix(store.URL, "https://")}}
	b = encode(policy)
	srv, e = NewRelay(b, pin(b), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	mode.Store("")
	run(ctx, req, 200)
	mode.Store("object")
	if !bytes.Equal(archive, run(ctx, req, 200)) {
		t.Fatal("redirected content")
	}
	for _, m := range []string{"chain", "insecure", "limited", "short"} {
		mode.Store(m)
		run(ctx, req, 502)
	}
	if visits.Load() != 2 {
		t.Fatal("unexpected object request count", visits.Load())
	}
	mode.Store("hang")
	live, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); run(live, req, 502) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("transfer absent")
	}
	run(ctx, req, 429)
	cancel()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("transfer not cancelled")
	}
	<-done
	srv.until = time.Now()
	run(ctx, req, 403)
}

func TestPinnedPlatform(t *testing.T) {
	g := Grant{Digest: "sha256:" + strings.Repeat("1", 64), Platform: "linux/arm64/v8"}
	for index, media := range map[string]string{oci + "index.v1+json": oci + "manifest.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json": "application/vnd.docker.distribution.manifest.v2+json"} {
		d := fmt.Sprintf(`{"digest":%q,"mediaType":%q,"size":943,"platform":{"architecture":"arm64","os":"linux","variant":"v8"}}`, g.Digest, media)
		other := strings.ReplaceAll(d, g.Digest, "sha256:"+strings.Repeat("2", 64))
		for i, entries := range []string{other + "," + d, other, d + "," + d, strings.Replace(d, "arm64", "amd64", 1), strings.Replace(d, "943", "0", 1)} {
			raw := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, index, entries)
			n, m := selectManifest(raw, g)
			if i == 0 && (n != 943 || m != media) || i != 0 && n != 0 {
				t.Errorf("index %s case %d: %d %s", index, i, n, m)
			}
		}
	}
}
