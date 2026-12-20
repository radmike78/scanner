// Package rebuild assembles private, offline application candidates.
package rebuild

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/collect"
)

// Image holds an untested OCI image layout tar. Manifest and Layer identify
// the platform manifest and newly appended application blob respectively.
// Neither digest is evidence of application health or scan coverage.
type Image struct {
	Archive  []byte
	Manifest string
	Layer    string
}

const (
	ociWork     = "opt/krino-app"
	ociUID      = "65532:65532"
	ociMetadata = 256 << 10
)

var (
	errOCIBase     = errors.New("unsupported or unverified OCI runtime")
	errOCIConflict = errors.New("unsafe runtime layer or application path collision")
	errOCIInput    = errors.New("invalid or oversized application tree or startup")
	errOCIOutput   = errors.New("candidate exceeded OCI limits or failed readback")
	ociComponent   = regexp.MustCompile(`^[a-zA-Z0-9_@+][a-zA-Z0-9_@+.-]{0,89}$`)
	ociHash        = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	ociPrivateKey  = regexp.MustCompile(`-----BEGIN ([A-Z0-9]{1,16} ){0,3}PRIVATE KEY-----`)
)

type ociDescriptor struct {
	Media  string `json:"mediaType"`
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}

func ociDigest(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
func ociDescribe(kind string, b []byte) ociDescriptor {
	return ociDescriptor{ocilimits.OCI + kind, ociDigest(b), len(b)}
}
func (d ociDescriptor) key() string { return "blobs/sha256/" + strings.TrimPrefix(d.Digest, "sha256:") }

type ociManifest struct {
	Schema      int               `json:"schemaVersion"`
	Media       string            `json:"mediaType"`
	Config      ociDescriptor     `json:"config"`
	Layers      []ociDescriptor   `json:"layers"`
	Annotations map[string]string `json:"annotations,omitempty"`
}
type ociRootFS struct {
	Type string   `json:"type"`
	IDs  []string `json:"diff_ids"`
}
type ociRuntime struct {
	User       string   `json:"User"`
	WorkingDir string   `json:"WorkingDir"`
	Entrypoint []string `json:"Entrypoint"`
	Env        []string `json:"Env"`
}

func ociCommand(files map[string][]byte, startup []string) (ociRuntime, bool) {
	const dir = "/" + ociWork
	var cfg ociRuntime
	if len(startup) < 2 || len(startup) > 3 {
		return cfg, false
	}
	entry := startup[len(startup)-1]
	if len(entry) > 200 || len(files[entry]) == 0 {
		return cfg, false
	}
	cfg = ociRuntime{User: ociUID, WorkingDir: dir, Entrypoint: slices.Clone(startup), Env: []string{"PATH=/usr/local/bin:/usr/bin:/bin"}}
	switch startup[0] {
	case "/usr/local/bin/python3":
		cfg.Env = append(cfg.Env, "PYTHONPATH="+dir, "PYTHONDONTWRITEBYTECODE=1")
		return cfg, len(startup) == 2 && path.Ext(entry) == ".py"
	case "/usr/local/bin/node":
		ext := path.Ext(entry)
		return cfg, len(startup) == 2 && (ext == ".js" || ext == ".mjs" || ext == ".cjs")
	case "/usr/bin/java":
		return cfg, len(startup) == 3 && startup[1] == "-jar" && path.Ext(entry) == ".jar"
	}
	return cfg, false
}

// Keep the same credential and startup-hook exclusions at the packaging
// boundary. This is not a credential scanner. Caller policy must authorize
// each file and exclude secrets before passing immutable bytes to Assemble.
func ociPayload(name string, b []byte) bool {
	switch path.Base(name) {
	case "sitecustomize.py", "usercustomize.py", "credentials", "credentials.json", "auth.json", "pip.conf", "npmrc", "id_rsa", "id_ed25519":
		return false
	}
	switch path.Ext(name) {
	case ".pth", ".pyc", ".pyo", ".exe", ".dll", ".so", ".node", ".key", ".pfx", ".p12", ".dylib", ".wasm", ".sh", ".bat", ".ps1":
		return false
	}
	return !bytes.HasPrefix(b, []byte("\x7fELF")) && !bytes.HasPrefix(b, []byte("MZ\x90\x00")) && !ociPrivateKey.Match(b)
}

func ociTree(files map[string][]byte) ([]string, bool) {
	if len(files) == 0 || len(files) > 2048 {
		return nil, false
	}
	dirs := map[string]string{"": ociWork}
	// Reject aliases, including a file named like another file's directory.
	names := map[string]bool{}
	budget := 24 << 20
	for file, b := range files {
		if len(file) > 200 || len(b) > 16<<20 || len(b) > budget || !fs.ValidPath(file) || strings.Count(file, "/") > 23 {
			return nil, false
		}
		budget -= len(b)
		for part := range strings.SplitSeq(file, "/") {
			if !ociComponent.MatchString(part) {
				return nil, false
			}
		}
		key := strings.ToLower(file)
		if names[key] || !ociPayload(key, b) {
			return nil, false
		}
		names[key] = true
	}
	for file := range files {
		for parent := path.Dir(file); parent != "."; parent = path.Dir(parent) {
			key := strings.ToLower(parent)
			full := ociWork + "/" + parent
			if names[key] || dirs[key] != "" && dirs[key] != full {
				return nil, false
			}
			dirs[key] = full
			if len(dirs) > 4096 {
				return nil, false
			}
		}
	}
	return slices.Sorted(maps.Values(dirs)), true
}

func ociWrite(w *tar.Writer, name string, b []byte, dir bool) bool {
	h := &tar.Header{Name: name, Mode: 0444, Size: int64(len(b)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
	if dir {
		h.Mode = 0555
		h.Typeflag = tar.TypeDir
	}
	if w.WriteHeader(h) != nil {
		return false
	}
	n, e := w.Write(b)
	return n == len(b) && e == nil
}

func ociAppLayer(dirs []string, files map[string][]byte, hasOpt bool) ([]byte, error) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if !hasOpt && !ociWrite(w, "opt", nil, true) {
		return nil, errOCIInput
	}
	for _, dir := range dirs {
		if !ociWrite(w, dir, nil, true) {
			return nil, errOCIInput
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if !ociWrite(w, ociWork+"/"+name, files[name], false) {
			return nil, errOCIInput
		}
	}
	if w.Close() != nil {
		return nil, errOCIInput
	}
	return buf.Bytes(), nil
}

// Assemble appends an immutable, non-executable data layer to one approved
// Linux runtime. The caller supplies the manifest pin independently of the
// base, binds files and startup to a tenant authorization and owns all buffers.
// No host files, shell, registry, package manager or signing key are accessed.
func Assemble(base []byte, manifest string, files map[string][]byte, startup []string) (*Image, error) {
	dirs, ok := ociTree(files)
	if !ok {
		return nil, errOCIInput
	}
	cfg, ok := ociCommand(files, startup)
	if !ok {
		return nil, errOCIInput
	}
	b, err := ociRead(base, manifest)
	if err != nil {
		return nil, err
	}
	hasOpt, ok := b.safeRuntime(strings.TrimPrefix(startup[0], "/"))
	if !ok {
		return nil, errOCIConflict
	}
	layer, err := ociAppLayer(dirs, files, hasOpt)
	if err != nil {
		return nil, err
	}
	image, err := b.appendLayer(layer, cfg)
	if err != nil {
		return nil, err
	}

	// The existing worker verifies the entire finished layout, including
	// every uncompressed diff ID, archive structure and aggregate budgets.
	// Scratch and other limited images may still have partial inventories.
	a, _, err := collect.OfflineFile(context.Background(), bytes.NewReader(image.Archive), int64(len(image.Archive)), image.Manifest, b.platform(), ocilimits.Policy{})
	if err != nil || a == nil || a.Source.Digest != image.Manifest || a.User != cfg.User || a.Config == nil || a.Config.WorkingDir != cfg.WorkingDir ||
		!slices.Equal(a.Config.Entrypoint, startup) || len(a.Config.Cmd) > 0 {
		return nil, errOCIOutput
	}
	return image, nil
}

func (b *ociBase) appendLayer(layer []byte, cfg ociRuntime) (*Image, error) {
	device := ociDescribe("layer.v1.tar", layer)
	configData, err := json.Marshal(struct {
		ociPlatform
		Root   ociRootFS  `json:"rootfs"`
		Config ociRuntime `json:"config"`
	}{b.target, ociRootFS{"layers", append(slices.Clone(b.ids), device.Digest)}, cfg})
	if err != nil {
		return nil, errOCIOutput
	}
	config := ociDescribe("config.v1+json", configData)
	data, err := json.Marshal(ociManifest{
		Schema: 2, Media: ocilimits.OCI + "manifest.v1+json", Config: config,
		Layers: append(slices.Clone(b.layers), device),
	})
	if err != nil {
		return nil, errOCIOutput
	}
	ref := ociDescribe("manifest.v1+json", data)
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ocilimits.OCI + "index.v1+json", "manifests": []ociDescriptor{ref}}, json.Deterministic(true))
	if err != nil {
		return nil, errOCIOutput
	}
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	add := func(file string, raw []byte) bool {
		return int64(out.Len()+len(raw)+2048) <= (ocilimits.Policy{}).Archive() && ociWrite(w, file, raw, false)
	}
	if !add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)) || !add("index.json", index) ||
		!add(ref.key(), data) || !add(config.key(), configData) {
		return nil, errOCIOutput
	}
	for _, d := range b.layers {
		if !add(d.key(), b.files[d.key()]) {
			return nil, errOCIOutput
		}
	}
	if !add(device.key(), layer) || w.Close() != nil {
		return nil, errOCIOutput
	}
	return &Image{Archive: out.Bytes(), Manifest: ref.Digest, Layer: device.Digest}, nil
}
