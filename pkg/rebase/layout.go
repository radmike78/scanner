package rebase

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/collect"
)

type descriptor struct {
	Media  string `json:"mediaType"`
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}

func (d descriptor) name() string { return "blobs/sha256/" + strings.TrimPrefix(d.Digest, "sha256:") }
func describe(media string, data []byte) descriptor {
	return descriptor{ocilimits.OCI + media, "sha256:" + sum(data), len(data)}
}

type manifest struct {
	Schema int          `json:"schemaVersion"`
	Media  string       `json:"mediaType"`
	Config descriptor   `json:"config"`
	Layers []descriptor `json:"layers"`
}

type configuration struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
	Root         struct {
		Type string   `json:"type"`
		IDs  []string `json:"diff_ids"`
	} `json:"rootfs"`
	Runtime jsontext.Value `json:"config"`
	Created jsontext.Value `json:"created,omitempty"`
	Author  jsontext.Value `json:"author,omitempty"`
	History jsontext.Value `json:"history,omitempty"`
}

type layout struct {
	policy ocilimits.Policy
	manifest
	config    configuration
	runtime   []byte
	blobs     map[string][]byte
	inventory *asset.Asset
}

func readImage(ctx context.Context, raw []byte, id, platform string) (*layout, error) {
	return readWithLimits(ctx, ocilimits.Policy{}, raw, id, platform)
}

func readWithLimits(ctx context.Context, policy ocilimits.Policy, raw []byte, id, platform string) (*layout, error) {
	// This is the same bounded verifier used by the acquisition worker.
	// It authenticates every blob, platform, expanded diff ID and tar entry.
	inv, cfg, err := collect.OfflineFile(ctx, bytes.NewReader(raw), int64(len(raw)), id, platform, policy)
	if err != nil || inv.Partial || len(inv.Gaps) > 0 {
		return nil, errImage
	}
	l := &layout{policy: policy, inventory: inv, blobs: map[string][]byte{}}
	r := bytes.NewReader(raw)
	t := tar.NewReader(r)
	for {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil || h.Size < 1 || h.Size > int64(r.Len()) {
			return nil, errImage
		}
		start := len(raw) - r.Len()
		l.blobs[h.Name] = raw[start : start+int(h.Size)]
	}
	strict := json.RejectUnknownMembers(true)
	if json.Unmarshal(l.blobs[descriptor{Digest: id}.name()], &l.manifest, strict) != nil ||
		ocilimits.Config(l.Media) == "" || l.Config.Digest != cfg ||
		json.Unmarshal(l.blobs[l.Config.name()], &l.config, strict) != nil ||
		len(l.Layers) != len(l.config.Root.IDs) {
		return nil, errImage
	}
	if len(l.config.Runtime) == 0 {
		l.config.Runtime = jsontext.Value("{}")
	}
	if l.config.Runtime.Kind() != '{' || l.config.Runtime.Compact() != nil {
		return nil, errImage
	}
	l.runtime = l.config.Runtime
	return l, nil
}

// No application layer may shadow the OS or an inherited file, including one
// newly introduced by the replacement. Require a dedicated application tree.
func (l *layout) separate(ctx context.Context, layers []descriptor, app bool, roots map[string]bool) bool {
	left := l.policy.Expanded()
	hasPayload := false
	for _, d := range layers {
		var src io.Reader = bytes.NewReader(l.blobs[d.name()])
		if d.Media == ocilimits.OCI+"layer.v1.tar+gzip" || d.Media == ocilimits.DockerLayer {
			z, err := gzip.NewReader(src)
			if err != nil {
				return false
			}
			defer z.Close()
			src = z
		}
		limit := &io.LimitedReader{R: src, N: left + 1}
		t := tar.NewReader(limit)
		for {
			h, e := t.Next()
			if e == io.EOF {
				break
			}
			if e != nil || ctx.Err() != nil {
				return false
			}
			p := path.Clean(h.Name)
			root, _, sub := strings.Cut(p, "/")
			if !app {
				if roots[root] || strings.HasPrefix(root, ".wh.") {
					return false
				}
				continue
			}
			switch root {
			case "app", "workspace", "srv", "opt":
			default:
				return false
			}
			if strings.Contains("/"+p, "/.wh.") || h.Mode&06002 != 0 || (!sub && h.Typeflag != tar.TypeDir) {
				return false
			}
			roots[root] = true
			hasPayload = hasPayload || h.Typeflag == tar.TypeReg && h.Size > 0
		}
		left = limit.N - 1
		if left < 0 {
			return false
		}
	}
	return !app || hasPayload
}

func compose(ctx context.Context, app, old, next *layout) ([]byte, string, []string, error) {
	n := len(old.Layers)
	if n >= len(app.Layers) || !slices.Equal(app.Layers[:n], old.Layers) || !slices.Equal(app.config.Root.IDs[:n], old.config.Root.IDs) ||
		!bytes.Equal(old.runtime, next.runtime) || slices.Equal(old.config.Root.IDs, next.config.Root.IDs) ||
		len(next.Layers)+len(app.Layers)-n > app.policy.Count() {
		return nil, "", nil, errLayers
	}
	var runtime map[string]jsontext.Value
	if json.Unmarshal(app.runtime, &runtime) != nil {
		return nil, "", nil, errImage
	}
	for field, raw := range runtime {
		if strings.EqualFold(field, "Labels") {
			var labels map[string]string
			if json.Unmarshal(raw, &labels) != nil {
				return nil, "", nil, errImage
			}
			for k := range labels {
				if strings.HasPrefix(strings.ToLower(k), "org.opencontainers.image.base.") {
					return nil, "", nil, errLayers
				}
			}
		}
	}
	roots := map[string]bool{}
	if !app.separate(ctx, app.Layers[n:], true, roots) || len(roots) == 0 ||
		!old.separate(ctx, old.Layers, false, roots) || !next.separate(ctx, next.Layers, false, roots) {
		return nil, "", nil, errLayers
	}
	// Preserve the application's runtime config, without transplanting
	// authorship, timestamps or stale history from the prior build.
	cfg := app.config
	cfg.Author, cfg.History, cfg.Created = nil, nil, nil
	cfg.Root.IDs = slices.Concat(next.config.Root.IDs, app.config.Root.IDs[n:])
	cfgData, err := json.Marshal(cfg, json.Deterministic(true))
	if err != nil {
		return nil, "", nil, errImage
	}
	m := app.manifest
	m.Layers = slices.Concat(next.Layers, app.Layers[n:])
	// Docker schema 2 and OCI use the same gzip payload and SHA-256
	// digest. Convert only the descriptors after checking the exact base
	// prefix and verifying every compressed and inflated input.
	m.Media = ocilimits.OCI + "manifest.v1+json"
	for i := range m.Layers {
		if m.Layers[i].Media == ocilimits.DockerLayer {
			m.Layers[i].Media = ocilimits.OCI + "layer.v1.tar+gzip"
		}
	}
	m.Config = describe("config.v1+json", cfgData)
	manifestData, err := json.Marshal(m)
	if err != nil {
		return nil, "", nil, errImage
	}
	id := describe("manifest.v1+json", manifestData)
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ocilimits.OCI + "index.v1+json", "manifests": []descriptor{id}}, json.Deterministic(true))
	if err != nil {
		return nil, "", nil, errImage
	}
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	add := func(name string, b []byte) bool {
		if int64(out.Len()+len(b)+2048) > app.policy.Archive() || ctx.Err() != nil {
			return false
		}
		if w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}) != nil {
			return false
		}
		_, e := w.Write(b)
		return e == nil
	}
	if !add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)) || !add("index.json", index) ||
		!add(id.name(), manifestData) || !add(m.Config.name(), cfgData) {
		return nil, "", nil, errImage
	}
	var preserved []string
	for i, d := range m.Layers {
		source := next
		if i >= len(next.Layers) {
			source = app
			preserved = append(preserved, d.Digest)
		}
		if !add(d.name(), source.blobs[d.name()]) {
			return nil, "", nil, errImage
		}
	}
	if w.Close() != nil {
		return nil, "", nil, errImage
	}
	return out.Bytes(), id.Digest, preserved, nil
}
