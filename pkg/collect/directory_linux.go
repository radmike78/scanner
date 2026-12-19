package collect

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/asset"
)

// OfflineDirectory inventories the pinned platform of an operator-selected
// Linux OCI directory. Read only regular files via pinned directory handles.
// The caller is responsible for obtaining a trusted platform manifest pin.
func OfflineDirectory(path, expected, platform string, limit int64) (*asset.Asset, string, error) {
	if !offlineScope(platform, limit) {
		return nil, "", errLayout
	}
	root, err := fileguard.LocalRoot(path, false)
	if err != nil {
		return nil, "", errLayout
	}
	defer root.Close()
	blobs, err := fileguard.Child(root, "blobs")
	if err != nil {
		return nil, "", errLayout
	}
	defer blobs.Close()
	hashes, err := fileguard.Child(blobs, "sha256")
	if err != nil {
		return nil, "", errLayout
	}
	defer hashes.Close()
	left := limit
	read := func(dir *os.Root, name string, maxSize int64) []byte {
		f, n, err := fileguard.LocalFile(dir, name, min(left, maxSize), false)
		if err != nil {
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(f, n+1))
		if closeErr := f.Close(); err != nil || closeErr != nil || int64(len(data)) != n {
			return nil
		}
		left -= n
		return data
	}
	files := map[string][]byte{}
	for _, name := range []string{"oci-layout", "index.json", "manifest.json"} {
		if name == "manifest.json" {
			if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		files[name] = read(root, name, metadataLimit)
		if files[name] == nil {
			return nil, "", errLayout
		}
	}
	load := func(b blobRef) []byte {
		id, ok := strings.CutPrefix(b.Digest, "sha256:")
		if !ok || len(id) != 64 || id != strings.ToLower(id) {
			return nil
		}
		if _, err := hex.DecodeString(id); err != nil {
			return nil
		}
		return read(hashes, id, int64(b.Size))
	}
	return verifyLayout(files, expected, platform, limit, false, load, nil)
}
