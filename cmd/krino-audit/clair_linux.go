package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

// A dedicated, offline Clair pod shares only loopback. No endpoint, layer
// URL or authorization header is taken from the archive or the web client.
func (a subject) clair(ctx context.Context, root string, f approval) ([]byte, error) {
	state, e := read(filepath.Join(root, "clair-state.json"), 64<<10)
	if e != nil || hash(state) != f.Digest {
		return nil, invalid
	}
	var approved struct {
		Version   string    `json:"version"`
		Issued    time.Time `json:"issued"`
		Manifests []string  `json:"manifests"`
	}
	if json.Unmarshal(state, &approved) != nil || approved.Version != versions["clair"] || !approved.Issued.Equal(f.Issued) || !slices.Contains(approved.Manifests, a.image.Digest) {
		return nil, invalid
	}
	token, e := read(filepath.Join(root, "clair.token"), 4096)
	if e != nil || strings.TrimSpace(string(token)) == "" {
		return nil, invalid
	}
	// The worker has already checked the spool and its configured budget.
	// Recheck content addresses and serve each request with a private cursor.
	file, e := fileguard.Open(a.file, 192<<20, true)
	if e != nil {
		return nil, invalid
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil {
		return nil, invalid
	}
	blobs := map[string]*io.SectionReader{}
	src := &io.LimitedReader{R: file, N: info.Size()}
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || ctx.Err() != nil {
			return nil, invalid
		}
		if strings.HasPrefix(h.Name, "blobs/sha256/") {
			start := info.Size() - src.N
			sum := sha256.New()
			n, err := io.CopyN(sum, tr, h.Size)
			id := fmt.Sprintf("%x", sum.Sum(nil))
			if err != nil || n != h.Size || h.Name != "blobs/sha256/"+id {
				return nil, invalid
			}
			blobs["sha256:"+id] = io.NewSectionReader(file, start, n)
		}
	}
	manifest := blobs[a.image.Digest]
	if manifest == nil {
		return nil, invalid
	}
	raw, e := bounded(manifest, 256<<10)
	if e != nil {
		return nil, invalid
	}
	var doc struct {
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Layers) == 0 {
		return nil, invalid
	}
	files := map[string]*io.SectionReader{}
	var layers []map[string]string
	for _, ref := range doc.Layers {
		b, ok := blobs[ref.Digest]
		if !ok {
			return nil, invalid
		}
		path := "/layer/" + strings.TrimPrefix(ref.Digest, "sha256:")
		files[path] = b
		layers = append(layers, map[string]string{"hash": ref.Digest, "uri": "http://127.0.0.1:8765" + path})
	}
	l, e := net.Listen("tcp", "127.0.0.1:8765")
	if e != nil {
		return nil, invalid
	}
	srv := http.Server{ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 4096, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.RequestURI]
		if !ok || r.Method != "GET" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.Copy(w, io.NewSectionReader(b, 0, b.Size()))
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	body, e := json.Marshal(map[string]any{"hash": a.image.Digest, "layers": layers})
	if e != nil {
		return nil, invalid
	}
	call := func(method, path string, data []byte, status int) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, method, "http://127.0.0.1:6060"+path, bytes.NewReader(data))
		if err != nil {
			return nil, invalid
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		req.Header.Set("Accept", "application/json")
		if method == "POST" {
			req.Header.Set("Content-Type", "application/vnd.clair.manifest.v1+json")
		}
		transport := http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
		res, err := transport.RoundTrip(req)
		if err != nil {
			return nil, invalid
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			return nil, invalid
		}
		return bounded(res.Body, 1<<20)
	}
	index, e := call("POST", "/indexer/api/v1/index_report", body, 201)
	var d struct {
		Hash    string `json:"manifest_hash"`
		Success bool   `json:"success"`
		State   string `json:"state"`
	}
	if e != nil || json.Unmarshal(index, &d) != nil || d.Hash != a.image.Digest || !d.Success || d.State != "IndexFinished" {
		return nil, invalid
	}
	return call("GET", "/matcher/api/v1/vulnerability_report/"+a.image.Digest, nil, 200)
}
