package collect

import (
	"archive/tar"
	"bytes"
	"encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Populate only the locally constructed files. Never extract untrusted paths.
func inventoryDirectory(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	raw, id := layered(t, "arm64")
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || !filepath.IsLocal(h.Name) {
			t.Fatal("invalid test fixture")
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, h.Name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, id
}

func TestPinnedDirectory(t *testing.T) {
	dir, id := inventoryDirectory(t)
	idx := filepath.Join(dir, "index.json")
	raw, err := os.ReadFile(idx)
	if err != nil {
		t.Fatal(err)
	}
	var src struct {
		Manifests []blobRef `json:"manifests"`
	}
	if err = json.Unmarshal(raw, &src); err != nil {
		t.Fatal(err)
	}
	chosen := src.Manifests[0]
	other := chosen
	other.Digest = "sha256:" + strings.Repeat("f", 64)
	index := func(refs ...blobRef) {
		b, err := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": refs, "annotations": map[string]string{"local": "test"}})
		if err != nil || os.WriteFile(idx, b, 0600) != nil {
			t.Fatal("fixture index")
		}
	}
	index(other, chosen)
	got, cfg, err := OfflineDirectory(dir, id, "linux/arm64", 64<<20)
	if err != nil || got.ID != id || cfg == "" || len(got.Packages) != 1 || got.Packages[0].Name != "after" {
		t.Fatal(err)
	}
	reject := func(pin, platform string, budget int64) {
		t.Helper()
		if a, _, err := OfflineDirectory(dir, pin, platform, budget); err == nil || a != nil {
			t.Fatal("ambiguous or unsafe layout accepted")
		}
	}
	reject(id, "linux/amd64", 64<<20)
	reject(id, "linux/arm64", 1024)
	reject(other.Digest, "linux/arm64", 64<<20)
	index(chosen, chosen)
	reject(id, "linux/arm64", 64<<20)
	index(chosen)
	name := filepath.Join(dir, "blobs", "sha256", strings.TrimPrefix(id, "sha256:"))
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	reject(id, "linux/arm64", 64<<20)
}

func TestDirectoryRefusesLinks(t *testing.T) {
	for _, target := range []string{".", "blobs", "blobs/sha256", "index.json", "manifest"} {
		t.Run(target, func(t *testing.T) {
			dir, id := inventoryDirectory(t)
			if target == "manifest" {
				target = "blobs/sha256/" + strings.TrimPrefix(id, "sha256:")
			}
			name := filepath.Join(dir, target)
			if err := os.Rename(name, name+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(name+".real", name); err != nil {
				t.Fatal(err)
			}
			if a, _, err := OfflineDirectory(dir, id, "linux/arm64", 64<<20); err == nil || a != nil {
				t.Fatal("accepted symlink")
			}
		})
	}
}
