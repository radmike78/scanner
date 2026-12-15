package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/radmike78/scanner/pkg/asset"
)

var errLayout = errors.New("invalid or unsupported offline OCI archive")

type blobRef struct {
	Digest string `json:"digest"`
	Media  string `json:"mediaType"`
	Size   int    `json:"size"`
}

func sha(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

// OfflineImage inventories a bounded single-manifest, multilayer
// Linux amd64 layout without extracting files or running image code. The
// caller must obtain the expected manifest from an authenticated source.
// Reject alternate Docker loader interpretations of the same archive.
func OfflineImage(r io.Reader, expected string) (*asset.Asset, string, error) {
	return offlineImage(r, expected, "linux/amd64", 64<<20, true)
}

// OfflineInventory verifies a single platform OCI layout tar. Unlike the
// fixed comparison profile it permits OCI-only archives. An optional Docker
// manifest must agree exactly. The same ceiling bounds encoded and expanded
// bytes independently. No archive member becomes a host path.
func OfflineInventory(r io.Reader, expected, platform string, budget int64) (*asset.Asset, string, error) {
	return offlineImage(r, expected, platform, budget, false)
}
func offlineImage(r io.Reader, expected, platform string, limit int64, comparison bool) (*asset.Asset, string, error) {
	if limit < 1 || limit > 64<<20 || (platform != "linux/amd64" && platform != "linux/arm64" && platform != "linux/arm64/v8") {
		return nil, "", errLayout
	}

	const maxLayers = 16
	limited := &io.LimitedReader{R: r, N: limit + 1}
	tr := tar.NewReader(limited)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Linkname != "" || h.Size <= 0 || h.Size > limited.N || len(files) >= 5+maxLayers || files[h.Name] != nil {
			return nil, "", errLayout
		}
		b, err := io.ReadAll(tr)
		if err != nil || int64(len(b)) != h.Size {
			return nil, "", errLayout
		}
		files[h.Name] = b
	}
	tail, err := io.ReadAll(limited)
	if err != nil || limited.N <= 0 || len(bytes.Trim(tail, "\x00")) != 0 || len(files) < 5 {
		return nil, "", errLayout
	}
	const oci = "application/vnd.oci.image."
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	var index struct {
		Version   int    `json:"schemaVersion"`
		Media     string `json:"mediaType"`
		Manifests []struct {
			blobRef
			Platform *struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant,omitempty"`
			} `json:"platform,omitempty"`
		} `json:"manifests"`
	}
	var image struct {
		Version int       `json:"schemaVersion"`
		Media   string    `json:"mediaType"`
		Config  blobRef   `json:"config"`
		Layers  []blobRef `json:"layers"`
	}
	var legacy []struct {
		Config           string
		Layers, RepoTags []string
	}
	const metadataLimit = 256 << 10
	for _, name := range []string{"oci-layout", "index.json", "manifest.json"} {
		if len(files[name]) > metadataLimit {
			return nil, "", errLayout
		}
	}
	strict := json.RejectUnknownMembers(true)
	name := func(b blobRef) string { return "blobs/" + strings.Replace(b.Digest, ":", "/", 1) }
	blob := func(b blobRef, kind string) []byte {
		data := files[name(b)]
		if (kind == "manifest.v1+json" || kind == "config.v1+json") && len(data) > metadataLimit || b.Media != oci+kind || len(data) != b.Size || len(data) == 0 || sha(data) != b.Digest {
			return nil
		}
		return data
	}
	if json.Unmarshal(files["oci-layout"], &layout, strict) != nil || layout.Version != "1.0.0" ||
		json.Unmarshal(files["index.json"], &index, strict) != nil || index.Version != 2 || index.Media != oci+"index.v1+json" || len(index.Manifests) != 1 || index.Manifests[0].Digest != expected ||
		json.Unmarshal(blob(index.Manifests[0].blobRef, "manifest.v1+json"), &image, strict) != nil || image.Version != 2 || image.Media != oci+"manifest.v1+json" || len(image.Layers) == 0 || len(image.Layers) > maxLayers {
		return nil, "", errLayout
	}
	legacyPresent := len(files["manifest.json"]) > 0
	wantFiles := 4 + len(image.Layers)
	if legacyPresent {
		wantFiles++
	}
	if len(files) != wantFiles || comparison && !legacyPresent {
		return nil, "", errLayout
	}
	if legacyPresent && (json.Unmarshal(files["manifest.json"], &legacy, strict) != nil || len(legacy) != 1 || legacy[0].Config != name(image.Config) || len(legacy[0].RepoTags) != 0 || len(legacy[0].Layers) != len(image.Layers)) {
		return nil, "", errLayout
	}
	var cfg v1.ConfigFile
	if json.Unmarshal(blob(image.Config, "config.v1+json"), &cfg) != nil || cfg.OS != "linux" || cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != len(image.Layers) {
		return nil, "", errLayout
	}
	actual := cfg.OS + "/" + cfg.Architecture
	if strings.Contains(cfg.Architecture, "/") {
		return nil, "", errLayout
	}
	if cfg.Variant != "" {
		actual += "/" + cfg.Variant
	}
	if actual != platform {
		return nil, "", errLayout
	}
	if p := index.Manifests[0].Platform; p != nil && (p.OS != cfg.OS || p.Architecture != cfg.Architecture || p.Variant != cfg.Variant) {
		return nil, "", errLayout
	}
	remaining := limit
	layers := make([]v1.Layer, 0, len(image.Layers))
	seen := map[string]bool{}
	for i, ref := range image.Layers {
		if seen[ref.Digest] || legacyPresent && legacy[0].Layers[i] != name(ref) {
			return nil, "", errLayout
		}
		seen[ref.Digest] = true
		kind := "layer.v1.tar"
		if ref.Media == oci+kind+"+gzip" {
			kind += "+gzip"
		}
		data := blob(ref, kind)
		if len(data) == 0 {
			return nil, "", errLayout
		}
		if kind == "layer.v1.tar+gzip" {
			compressed := bytes.NewReader(data)
			z, err := gzip.NewReader(compressed)
			if err != nil {
				return nil, "", errLayout
			}
			z.Multistream(false)
			data, err = io.ReadAll(io.LimitReader(z, remaining+1))
			if closeErr := z.Close(); err != nil || closeErr != nil || compressed.Len() != 0 {
				return nil, "", errLayout
			}
		}
		remaining -= int64(len(data))
		if remaining < 0 || sha(data) != cfg.RootFS.DiffIDs[i].String() || !validTarLayer(data) {
			return nil, "", errLayout
		}
		layers = append(layers, static.NewLayer(data, types.OCIUncompressedLayer))
	}
	a := &asset.Asset{ID: expected, Kind: asset.KindContainerImage, Name: expected, CollectedAt: time.Now().UTC(), User: cfg.Config.User, Config: imageConfig(&cfg), Platform: asset.Platform{OS: cfg.OS, Architecture: cfg.Architecture}, Source: asset.Source{Collector: "offline-oci", Digest: expected}}
	result, err := inventoryLayers(a, layers, limit)
	if err != nil {
		return nil, "", err
	}
	return result, image.Config.Digest, nil
}

// Strict offline subset. No link resolution, sparse files, alternate headers,
// duplicate names, hidden second archive or conflicting file/directory types.
func validTarLayer(data []byte) bool {
	if len(data) < 1024 || len(data)%512 != 0 || len(bytes.Trim(data[len(data)-1024:], "\x00")) != 0 {
		return false
	}
	src := bytes.NewReader(data)
	tr := tar.NewReader(src)
	seen := map[string]byte{}
	dirs := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			// archive/tar also accepts a missing terminator at an exact file boundary.
			return len(bytes.Trim(data[len(data)-src.Len():], "\x00")) == 0
		}
		if err != nil || h.Format != tar.FormatUSTAR || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir) || h.Linkname != "" || len(seen) >= 32768 || h.Size < 0 || h.Size > int64(src.Len())-1024 {
			return false
		}
		name := path.Clean(h.Name)
		if h.Name == "" || path.IsAbs(h.Name) || strings.ContainsRune(h.Name, '\\') || strings.Contains("/"+h.Name+"/", "/../") || seen[name] != 0 || strings.Count(name, "/") > 64 {
			return false
		}
		if h.Typeflag == tar.TypeDir && h.Size != 0 || h.Typeflag == tar.TypeReg && (name == "." || dirs[name] || strings.HasSuffix(h.Name, "/")) {
			return false
		}
		if strings.HasPrefix(path.Base(name), ".wh.") && (h.Size != 0 || h.Typeflag != tar.TypeReg) {
			return false
		}
		seen[name] = h.Typeflag
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if seen[parent] == tar.TypeReg {
				return false
			}
			if len(dirs) >= 65536 {
				return false
			}
			dirs[parent] = true
		}
	}
}
