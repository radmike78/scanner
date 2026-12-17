package automation

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path"
	"strings"

	"github.com/radmike78/scanner/internal/fileguard"
)

// These limits belong to the closed trial profile. Never extract files,
// interpret paths from descriptors, or select another manifest by tag.
const maxTrialExpanded int64 = 512 << 20

func verifyTrialLayout(parent *os.Root, stage string, s imageStage, manifest []byte, m trialManifest, c *trialConfig, app applicationLayer) (err error) {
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
		var expected *applicationLayer
		if i == len(m.Layers)-1 {
			expected = &app
		}
		if verifyLayer(root, layer, c.RootFS.IDs[i], &remaining, expected) != nil {
			return badTrial
		}
	}
	return nil
}

func verifyLayer(root *os.Root, layer trialDescriptor, diffID string, left *int64, app *applicationLayer) (err error) {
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
	return hashLayer(f, layer, diffID, left, app)
}

// Verify compressed descriptor and uncompressed diff ID in a single pass.
// A bounded reader on each side prevents a growing file or gzip bomb from
// overrunning the worker. A second member or trailing data is ambiguous.
func hashLayer(r io.Reader, layer trialDescriptor, diffID string, left *int64, app *applicationLayer) error {
	compressed, expanded := sha256.New(), sha256.New()
	limited := io.LimitedReader{R: r, N: layer.Size + 1}
	input := bufio.NewReader(io.TeeReader(&limited, compressed))
	stream, err := gzip.NewReader(input)
	if err != nil {
		return badTrial
	}
	stream.Multistream(false)
	bounded := io.LimitedReader{R: stream, N: *left + 1}
	decoded := io.TeeReader(&bounded, expanded)
	var readErr error
	if app == nil {
		_, readErr = io.Copy(io.Discard, decoded)
	} else {
		readErr = app.verify(decoded)
	}
	size := *left + 1 - bounded.N
	if errors.Join(readErr, stream.Close()) != nil || size <= 0 || size > *left {
		return badTrial
	}
	if _, err := input.ReadByte(); err != io.EOF || limited.N != 1 || layer.Digest != "sha256:"+hex.EncodeToString(compressed.Sum(nil)) || diffID != "sha256:"+hex.EncodeToString(expanded.Sum(nil)) {
		return badTrial
	}
	*left -= size
	return nil
}

// The reviewed Containerfile writes the executable and profile in the last
// layer. The only permitted negative case deliberately changes preprocessing.
// Read regular-file bytes in place. Never follow links or extract the archive.
type applicationLayer struct{ pin, profile string }

func (a applicationLayer) verify(src io.Reader) error {
	tr := tar.NewReader(src)
	seen := map[string]bool{}
	for count := 0; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || count >= 65536 || len(h.Name) > 4096 || path.IsAbs(h.Name) || strings.Contains("/"+h.Name+"/", "/../") {
			return badTrial
		}
		name := path.Clean(h.Name)
		switch name {
		case "opt", "opt/krino":
			if h.Typeflag != tar.TypeDir || h.Mode&0022 != 0 {
				return badTrial
			}
		case "opt/krino/probe", "opt/krino/profile":
			if h.Typeflag != tar.TypeReg || h.Linkname != "" || h.Size <= 0 || h.Size > 32<<20 || h.Uid != 0 || h.Gid != 0 {
				return badTrial
			}
			expected := a.pin
			mode := int64(0555)
			if name == "opt/krino/profile" {
				expected = digest([]byte(a.profile))
				mode = 0444
			}
			sum := sha256.New()
			n, err := io.Copy(sum, io.LimitReader(tr, h.Size+1))
			if err != nil || n != h.Size || h.Mode != mode || hex.EncodeToString(sum.Sum(nil)) != expected {
				return badTrial
			}
		default:
			if name == ".wh.opt" || name == "opt/.wh.krino" || strings.HasPrefix(name, "opt/krino/") {
				return badTrial
			}
			continue
		}
		if seen[name] {
			return badTrial
		}
		seen[name] = true
	}
	if !seen["opt/krino/probe"] || !seen["opt/krino/profile"] {
		return badTrial
	}
	// tar.Reader consumes the logical end markers. Permit block padding only.
	tail, err := io.ReadAll(io.LimitReader(src, 65537))
	if err != nil || len(tail) > 65536 || len(bytes.Trim(tail, "\x00")) != 0 {
		return badTrial
	}
	return nil
}
