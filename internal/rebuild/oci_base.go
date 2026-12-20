package rebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"path"
	"strings"

	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/collect"
)

type ociPlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

type ociBase struct {
	target ociPlatform
	ids    []string
	layers []ociDescriptor
	files  map[string][]byte
}

func (b *ociBase) platform() string {
	s := b.target.OS + "/" + b.target.Architecture
	if b.target.Variant != "" {
		s += "/" + b.target.Variant
	}
	return s
}

// Slice the immutable input without extracting or using archive member names
// as host paths. This pass also covers the empty-layer scratch case, which
// the existing inventory worker cannot scan until a layer has been appended.
func ociMembers(raw []byte) map[string][]byte {
	policy := ocilimits.Policy{}
	if len(raw) < 1024 || len(raw)%512 != 0 || int64(len(raw)) > policy.Archive() {
		return nil
	}
	parts := map[string][]byte{}
	r := bytes.NewReader(raw)
	t := tar.NewReader(r)
	for {
		before := r.Len()
		h, e := t.Next()
		if e == io.EOF {
			if before-r.Len() < 1024 || len(bytes.Trim(raw[len(raw)-r.Len():], "\x00")) != 0 {
				return nil
			}
			return parts
		}
		if e != nil || len(parts) >= 4+policy.Count() || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg ||
			h.Linkname != "" || h.Size <= 0 || h.Size > int64(r.Len()) || parts[h.Name] != nil {
			return nil
		}
		at := len(raw) - r.Len()
		if _, e := io.CopyN(io.Discard, t, h.Size); e != nil {
			return nil
		}
		parts[h.Name] = raw[at : at+int(h.Size)]
	}
}

func ociRead(raw []byte, expected string) (*ociBase, error) {
	if !ociHash.MatchString(expected) {
		return nil, errOCIBase
	}
	b := &ociBase{files: ociMembers(raw)}
	meta := func(d ociDescriptor, kind string) []byte {
		p := b.files[d.key()]
		if len(p) < 1 || len(p) > ociMetadata || ociDescribe(kind, p) != d {
			return nil
		}
		return p
	}
	strict := json.RejectUnknownMembers(true)
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	var index struct {
		Schema    int    `json:"schemaVersion"`
		Media     string `json:"mediaType"`
		Manifests []struct {
			ociDescriptor
			Platform *ociPlatform `json:"platform,omitempty"`
		} `json:"manifests"`
	}
	if len(b.files["oci-layout"]) > ociMetadata || len(b.files["index.json"]) > ociMetadata ||
		json.Unmarshal(b.files["oci-layout"], &layout, strict) != nil || layout.Version != "1.0.0" ||
		json.Unmarshal(b.files["index.json"], &index, strict) != nil || index.Schema != 2 || index.Media != ocilimits.OCI+"index.v1+json" ||
		len(index.Manifests) != 1 || index.Manifests[0].Digest != expected {
		return nil, errOCIBase
	}
	ref := index.Manifests[0]
	var m ociManifest
	if json.Unmarshal(meta(ref.ociDescriptor, "manifest.v1+json"), &m, strict) != nil || m.Schema != 2 || m.Media != ref.Media ||
		m.Layers == nil || len(m.Layers) >= (ocilimits.Policy{}).Count() {
		return nil, errOCIBase
	}
	var config struct {
		ociPlatform
		Root    ociRootFS      `json:"rootfs"`
		Config  jsontext.Value `json:"config,omitempty"`
		History jsontext.Value `json:"history,omitempty"`
		Created jsontext.Value `json:"created,omitempty"`
		Author  jsontext.Value `json:"author,omitempty"`
	}
	if json.Unmarshal(meta(m.Config, "config.v1+json"), &config, strict) != nil ||
		config.OS != "linux" || config.Root.Type != "layers" || config.Root.IDs == nil || len(config.Root.IDs) != len(m.Layers) ||
		(ref.Platform != nil && *ref.Platform != config.ociPlatform) {
		return nil, errOCIBase
	}
	b.target, b.layers, b.ids = config.ociPlatform, m.Layers, config.Root.IDs
	if !(b.target.Architecture == "amd64" && b.target.Variant == "" ||
		b.target.Architecture == "arm64" && (b.target.Variant == "" || b.target.Variant == "v8")) {
		return nil, errOCIBase
	}
	if len(b.layers) == 0 {
		// Only the exact four authenticated layout members. No alternate
		// loader view or base filesystem exists in this fixture profile.
		if len(b.files) != 4 {
			return nil, errOCIBase
		}
		return b, nil
	}
	_, cfg, err := collect.OfflineFile(context.Background(), bytes.NewReader(raw), int64(len(raw)), expected, b.platform(), ocilimits.Policy{})
	if err != nil || cfg != m.Config.Digest {
		return nil, errOCIBase
	}
	return b, nil
}

// The common reader already validated tar structure, expanded digest, member
// types and resource bounds. Apply the narrower runtime overlay policy here.
func (b *ociBase) safeRuntime(command string) (bool, bool) {
	if len(b.layers) == 0 {
		return false, true
	}
	left := (ocilimits.Policy{}).Expanded()
	var hasOpt, found bool
	for _, d := range b.layers {
		var src io.Reader = bytes.NewReader(b.files[d.key()])
		if d.Media == ocilimits.OCI+"layer.v1.tar+gzip" {
			z, e := gzip.NewReader(src)
			if e != nil {
				return false, false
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
			if e != nil {
				return false, false
			}
			p := path.Clean(h.Name)
			if strings.Contains("/"+p, "/.wh.") || p == ociWork || strings.HasPrefix(p, ociWork+"/") {
				return false, false
			}
			if p == "opt" || strings.HasPrefix(p, "opt/") {
				hasOpt = true
			}
			if p == "opt" || p == "." || strings.HasPrefix(command, p+"/") {
				if h.Typeflag != tar.TypeDir || h.Uid != 0 || h.Mode&0022 != 0 || h.Mode&0001 == 0 {
					return false, false
				}
			}
			if p == command {
				if h.Typeflag != tar.TypeReg || h.Size == 0 || h.Uid != 0 || h.Mode&06022 != 0 {
					return false, false
				}
				found = true
			}
			if strings.HasPrefix(p, command+"/") {
				return false, false
			}
		}
		if _, e := io.Copy(io.Discard, limit); e != nil || limit.N < 1 {
			return false, false
		}
		left = limit.N - 1
	}
	return hasOpt, found
}
