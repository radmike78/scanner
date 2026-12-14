package collect

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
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

// OfflineImage inventories the standalone builder's bounded single-layer
// Linux amd64 layout without extracting files or running image code. The
// caller must obtain the expected manifest from an authenticated source.
// Reject alternate Docker loader interpretations of the same archive.
func OfflineImage(r io.Reader, expected string) (*asset.Asset, string, error) {
	const limit = 64 << 20
	limited := &io.LimitedReader{R: r, N: limit + 1}
	tr := tar.NewReader(limited)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > limited.N || len(files) >= 6 || files[h.Name] != nil {
			return nil, "", errLayout
		}
		b, err := io.ReadAll(tr)
		if err != nil || int64(len(b)) != h.Size {
			return nil, "", errLayout
		}
		files[h.Name] = b
	}
	tail, err := io.ReadAll(limited)
	if err != nil || limited.N <= 0 || len(bytes.Trim(tail, "\x00")) != 0 || len(files) != 6 {
		return nil, "", errLayout
	}
	const oci = "application/vnd.oci.image."
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	var index struct {
		Version   int       `json:"schemaVersion"`
		Media     string    `json:"mediaType"`
		Manifests []blobRef `json:"manifests"`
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
	strict := json.RejectUnknownMembers(true)
	name := func(b blobRef) string { return "blobs/" + strings.Replace(b.Digest, ":", "/", 1) }
	blob := func(b blobRef, kind string) []byte {
		data := files[name(b)]
		if b.Media != oci+kind || len(data) != b.Size || len(data) == 0 || sha(data) != b.Digest {
			return nil
		}
		return data
	}
	if json.Unmarshal(files["oci-layout"], &layout, strict) != nil || layout.Version != "1.0.0" ||
		json.Unmarshal(files["index.json"], &index, strict) != nil || index.Version != 2 || index.Media != oci+"index.v1+json" || len(index.Manifests) != 1 || index.Manifests[0].Digest != expected ||
		json.Unmarshal(blob(index.Manifests[0], "manifest.v1+json"), &image, strict) != nil || image.Version != 2 || image.Media != oci+"manifest.v1+json" || len(image.Layers) != 1 ||
		json.Unmarshal(files["manifest.json"], &legacy, strict) != nil || len(legacy) != 1 || legacy[0].Config != name(image.Config) || len(legacy[0].RepoTags) != 0 || len(legacy[0].Layers) != 1 || legacy[0].Layers[0] != name(image.Layers[0]) {
		return nil, "", errLayout
	}
	var cfg v1.ConfigFile
	layer := blob(image.Layers[0], "layer.v1.tar")
	if layer == nil || json.Unmarshal(blob(image.Config, "config.v1+json"), &cfg) != nil || cfg.OS != "linux" || cfg.Architecture != "amd64" || cfg.RootFS.Type != "layers" || len(cfg.RootFS.DiffIDs) != 1 || cfg.RootFS.DiffIDs[0].String() != image.Layers[0].Digest {
		return nil, "", errLayout
	}
	a := &asset.Asset{ID: expected, Kind: asset.KindContainerImage, Name: expected, CollectedAt: time.Now().UTC(), User: cfg.Config.User, Config: imageConfig(&cfg), Platform: asset.Platform{OS: cfg.OS, Architecture: cfg.Architecture}, Source: asset.Source{Collector: "offline-oci", Digest: expected}}
	result, err := inventoryLayers(a, []v1.Layer{static.NewLayer(layer, types.OCIUncompressedLayer)}, int64(len(layer)))
	if err != nil {
		return nil, "", err
	}
	return result, image.Config.Digest, nil
}
