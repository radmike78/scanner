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
	"github.com/radmike78/scanner/internal/ocilimits"
	"github.com/radmike78/scanner/pkg/asset"
)

var errLayout = errors.New("invalid or unsupported offline OCI image")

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

const maxLayers = 16
const metadataLimit = 256 << 10

func offlineScope(platform string, limit int64) bool {
	return limit >= 1 && limit <= 64<<20 && (platform == "linux/amd64" || platform == "linux/arm64" || platform == "linux/arm64/v8")
}

func offlineImage(r io.Reader, expected, platform string, limit int64, comparison bool) (*asset.Asset, string, error) {
	if !offlineScope(platform, limit) {
		return nil, "", errLayout
	}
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
	return verifyLayout(files, expected, platform, limit, comparison, nil, nil)
}

// An archive must account for every byte and member. A local layout can
// contain other platforms. Only open the pinned manifest and its descendants.
func verifyLayout(files map[string][]byte, expected, platform string, limit int64, comparison bool, load func(blobRef) []byte, disk *spool) (*asset.Asset, string, error) {
	const oci = ocilimits.OCI
	count := maxLayers
	if disk != nil {
		count = disk.policy.Count()
	}
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	var index struct {
		Version     int               `json:"schemaVersion"`
		Media       string            `json:"mediaType"`
		Annotations map[string]string `json:"annotations,omitempty"`
		Manifests   []struct {
			Annotations map[string]string `json:"annotations,omitempty"`
			blobRef
			Platform *struct {
				OS           string `json:"os"`
				Architecture string `json:"architecture"`
				Variant      string `json:"variant,omitempty"`
			} `json:"platform,omitempty"`
		} `json:"manifests"`
	}
	var image struct {
		Annotations map[string]string `json:"annotations,omitempty"`
		Version     int               `json:"schemaVersion"`
		Media       string            `json:"mediaType"`
		Config      blobRef           `json:"config"`
		Layers      []blobRef         `json:"layers"`
	}
	var legacy []struct {
		Config           string
		Layers, RepoTags []string
	}
	for _, name := range []string{"oci-layout", "index.json", "manifest.json"} {
		if len(files[name]) > metadataLimit {
			return nil, "", errLayout
		}
	}
	strict := json.RejectUnknownMembers(true)
	name := func(b blobRef) string { return "blobs/" + strings.Replace(b.Digest, ":", "/", 1) }
	blob := func(b blobRef, kind string) []byte {
		if b.Media != kind || b.Size <= 0 || (ocilimits.Config(kind) != "" || kind == oci+"config.v1+json" || kind == ocilimits.DockerConfig) && b.Size > metadataLimit {
			return nil
		}
		data := files[name(b)]
		if disk != nil {
			data = disk.metadata(b)
		}
		if load != nil {
			data = load(b)
		}
		if len(data) != b.Size || sha(data) != b.Digest {
			return nil
		}
		return data
	}
	if json.Unmarshal(files["oci-layout"], &layout, strict) != nil || layout.Version != "1.0.0" ||
		json.Unmarshal(files["index.json"], &index, strict) != nil || index.Version != 2 || len(index.Manifests) == 0 || len(index.Manifests) > 256 ||
		(index.Media != oci+"index.v1+json" && (load == nil || index.Media != "")) {
		return nil, "", errLayout
	}
	if load == nil && (len(index.Manifests) != 1 || index.Annotations != nil || index.Manifests[0].Annotations != nil) {
		return nil, "", errLayout
	}
	selected := -1
	for i, descriptor := range index.Manifests {
		if descriptor.Digest != expected {
			continue
		}
		if selected != -1 {
			return nil, "", errLayout
		}
		selected = i
	}
	if selected < 0 {
		return nil, "", errLayout
	}
	media := index.Manifests[selected].Media
	configMedia := ocilimits.Config(media)
	if configMedia == "" || disk == nil && media != oci+"manifest.v1+json" || json.Unmarshal(blob(index.Manifests[selected].blobRef, media), &image, strict) != nil || image.Version != 2 || image.Media != media || len(image.Layers) == 0 || len(image.Layers) > count || disk == nil && image.Annotations != nil {
		return nil, "", errLayout
	}
	legacyPresent := len(files["manifest.json"]) > 0
	wantFiles := 4 + len(image.Layers)
	if legacyPresent {
		wantFiles++
	}
	if load == nil && len(files) != wantFiles || comparison && !legacyPresent {
		return nil, "", errLayout
	}
	if legacyPresent && (json.Unmarshal(files["manifest.json"], &legacy, strict) != nil || len(legacy) != 1 || legacy[0].Config != name(image.Config) || len(legacy[0].RepoTags) != 0 || len(legacy[0].Layers) != len(image.Layers)) {
		return nil, "", errLayout
	}
	var cfg v1.ConfigFile
	if json.Unmarshal(blob(image.Config, configMedia), &cfg) != nil || cfg.OS != "linux" || cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != len(image.Layers) {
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
	if p := index.Manifests[selected].Platform; p != nil && (p.OS != cfg.OS || p.Architecture != cfg.Architecture || p.Variant != cfg.Variant) {
		return nil, "", errLayout
	}
	remaining := limit
	layers := make([]v1.Layer, 0, len(image.Layers))
	seen := map[string]bool{expected: true, image.Config.Digest: true}
	resources := extractionBudget{entries: 65536, retained: 64 << 20}
	for i, ref := range image.Layers {
		if seen[ref.Digest] || legacyPresent && legacy[0].Layers[i] != name(ref) {
			return nil, "", errLayout
		}
		seen[ref.Digest] = true
		if !ocilimits.Layer(media, ref.Media) {
			return nil, "", errLayout
		}
		if disk != nil {
			if !disk.checkLayer(ref, cfg.RootFS.DiffIDs[i].String(), &remaining, &resources) {
				return nil, "", errLayout
			}
			continue
		}
		data := blob(ref, ref.Media)
		if len(data) == 0 {
			return nil, "", errLayout
		}
		if ref.Media == oci+"layer.v1.tar+gzip" {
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
	if disk != nil {
		v, err := walkSource(len(image.Layers), func(i int) (io.ReadCloser, error) {
			layer, e := disk.open(image.Layers[i])
			return layer, e
		}, limit)
		if err != nil {
			return nil, "", err
		}
		result, err := inventoryView(a, v)
		if err != nil {
			return nil, "", err
		}
		return result, image.Config.Digest, nil
	}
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
	return checkTarLayer(&io.LimitedReader{R: bytes.NewReader(data), N: int64(len(data)) + 1}, nil)
}
func checkTarLayer(src *io.LimitedReader, budget *extractionBudget) bool {
	start := src.N
	tr := tar.NewReader(src)
	seen := map[string]byte{}
	dirs := map[string]bool{}
	for {
		before := src.N
		h, err := tr.Next()
		if err == io.EOF {
			return before-src.N >= 1024 && zeroTail(src) && src.N > 0 && (start-src.N)%512 == 0
		}
		if err != nil || h.Format != tar.FormatUSTAR || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir) || h.Linkname != "" || len(seen) >= 32768 || h.Size < 0 || h.Size > src.N-1025 {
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
		if budget != nil {
			budget.entries--
			if h.Typeflag == tar.TypeReg && (interesting(name) || buildinfoFile(name) || runtimeMarker(name) && h.Size <= maxRuntimeMarker || h.Mode&0111 != 0 && h.Size >= minBinaryBytes && h.Size <= MaxBinaryBytes) {
				budget.retained -= h.Size
			}
			if budget.entries < 0 || budget.retained < 0 {
				return false
			}
		}
		if _, e := io.CopyN(io.Discard, tr, h.Size); e != nil {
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
