package automation

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/radmike78/scanner/internal/fileguard"
)

// These limits belong to the closed trial profile. Never extract files,
// interpret paths from descriptors, or select another manifest by tag.
const maxTrialExpanded int64 = 512 << 20

func verifyTrialLayout(parent *os.Root, stage string, s imageStage, manifest []byte, m trialManifest, c *trialConfig) (err error) {
	layout, err := fileguard.Child(parent, stage)
	if err != nil {
		return badTrial
	}
	defer func() { err = errors.Join(err, layout.Close()) }()
	d := packet{layout}
	var version struct {
		Version string `json:"imageLayoutVersion"`
	}
	var index struct {
		Version   int               `json:"schemaVersion"`
		Manifests []trialDescriptor `json:"manifests"`
	}
	if !imageDecode(d.get("oci-layout", 4096), &version) || version.Version != "1.0.0" ||
		json.Unmarshal(d.get("index.json", 65536), &index) != nil || index.Version != 2 || len(index.Manifests) != 1 ||
		index.Manifests[0] != (trialDescriptor{Digest: s.Manifest, Size: int64(len(manifest)), Media: m.Media}) {
		return badTrial
	}
	blobs, err := fileguard.Child(layout, "blobs")
	if err != nil {
		return badTrial
	}
	defer func() { err = errors.Join(err, blobs.Close()) }()
	root, err := fileguard.Child(blobs, "sha256")
	if err != nil {
		return badTrial
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	objects := packet{root}
	if !bytes.Equal(objects.get(strings.TrimPrefix(s.Manifest, "sha256:"), 65536), manifest) ||
		int64(len(objects.bound(s.ImageID, 2<<20, s.ImageID))) != m.Config.Size {
		return badTrial
	}
	remaining := maxTrialExpanded
	for i, layer := range m.Layers {
		if verifyLayer(root, layer, c.RootFS.IDs[i], &remaining) != nil {
			return badTrial
		}
	}
	return nil
}

func verifyLayer(root *os.Root, layer trialDescriptor, diffID string, left *int64) (err error) {
	if *left <= 0 || *left > maxTrialExpanded || !artifactID.MatchString(layer.Digest) || !artifactID.MatchString(diffID) {
		return badTrial
	}
	pin := strings.TrimPrefix(layer.Digest, "sha256:")
	f, n, err := fileguard.LocalFile(root, pin, 512<<20, true)
	if err != nil {
		return badTrial
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if n != layer.Size {
		return badTrial
	}
	return hashLayer(f, layer, diffID, left)
}

// Verify compressed descriptor and uncompressed diff ID in a single pass.
// A bounded reader on each side prevents a growing file or gzip bomb from
// overrunning the worker. A second member or trailing data is ambiguous.
func hashLayer(r io.Reader, layer trialDescriptor, diffID string, left *int64) error {
	compressed, expanded := sha256.New(), sha256.New()
	limited := io.LimitedReader{R: r, N: layer.Size + 1}
	input := bufio.NewReader(io.TeeReader(&limited, compressed))
	stream, err := gzip.NewReader(input)
	if err != nil {
		return badTrial
	}
	stream.Multistream(false)
	size, readErr := io.Copy(expanded, io.LimitReader(stream, *left+1))
	if errors.Join(readErr, stream.Close()) != nil || size <= 0 || size > *left {
		return badTrial
	}
	if _, err := input.ReadByte(); err != io.EOF || limited.N != 1 || layer.Digest != "sha256:"+hex.EncodeToString(compressed.Sum(nil)) || diffID != "sha256:"+hex.EncodeToString(expanded.Sum(nil)) {
		return badTrial
	}
	*left -= size
	return nil
}
