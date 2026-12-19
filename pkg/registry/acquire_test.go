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
	huge := blob
	huge.Size = maxArchive
	oversized := manifest(huge)
	digest := "sha256:" + pin(doc)
	const base = "/v2/lab/inert/"
	var calls, conditional atomic.Int32
	var mode atomic.Value
	mode.Store("")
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
	g := Grant{Origin: Origin{"testing", host, "lab/inert"}, Digest: digest, Platform: "linux/amd64"}
	big, other := g, g
	big.Digest = "sha256:" + pin(oversized)
	other.Platform = "linux/arm64"
	policy := TransferPolicy{AuditPin: pin(layer), Expires: time.Now().UTC().Add(time.Hour), Connections: []Connection{c}, Grants: []Grant{g, other, big}, CacheSeconds: 60}
	b := encode(policy)
	srv, e := NewRelay(b, pin(b), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewRelay(b, pin(config), time.Now()); e == nil {
		t.Fatal("policy substitution")
	}
	for _, change := range []func(*TransferPolicy){
		func(p *TransferPolicy) { p.Connections[0].Catalog = true },
		func(p *TransferPolicy) { p.Connections[0].Tenant = "other" },
		func(p *TransferPolicy) { p.Connections[0].Credential = "" },
		func(p *TransferPolicy) { p.Connections[0].Repositories = []string{"lab"} },
		func(p *TransferPolicy) { p.Expires = time.Now().Add(-time.Second) },
		func(p *TransferPolicy) { p.CacheSeconds = 301 },
	} {
		var v TransferPolicy
		if e := json.Unmarshal(b, &v); e != nil {
			t.Fatal(e)
		}
		change(&v)
		data := encode(v)
		if _, e := NewRelay(data, pin(data), time.Now()); e == nil {
			t.Error("invalid policy")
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
