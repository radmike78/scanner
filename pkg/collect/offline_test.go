package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/radmike78/scanner/internal/ocilimits"
)

func packed(t *testing.T, entries ...entryT) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		if err := w.WriteHeader(&tar.Header{Name: e.name, Size: int64(len(e.body)), Typeflag: e.typeflag, Linkname: e.link, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Produce a two-layer layout with independent descriptor and rootfs digests.
// The replacement precedes its opacity marker in the second layer.
func layered(t *testing.T, mode string) ([]byte, string) {
	t.Helper()
	const oci = "application/vnd.oci.image."
	encode := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var entries []entryT
	file := func(ref blobRef) string { return "blobs/" + strings.Replace(ref.Digest, ":", "/", 1) }
	blob := func(kind string, b []byte) blobRef {
		ref := blobRef{sha(b), oci + kind, len(b)}
		entries = append(entries, entryT{name: file(ref), body: b})
		return ref
	}
	pkg := func(name string) []byte {
		return []byte("Package: " + name + "\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n")
	}
	base := packed(t, entryT{name: "var/lib/dpkg/status", body: pkg("before")}, entryT{name: "app/package-lock.json", body: []byte(`{"lockfileVersion":3,"packages":{"node_modules/old":{"version":"1"}}}`)})
	upper := packed(t, entryT{name: "var/lib/dpkg/status", body: pkg("after")}, entryT{name: "var/lib/dpkg/.wh..wh..opq"}, entryT{name: ".wh.app"})
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	if _, err := gz.Write(upper); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if mode == "extra" {
		b.WriteByte(1)
	}
	if mode == "corrupt" {
		b.Bytes()[b.Len()-5] ^= 1
	}
	var layers []blobRef
	media := oci + "manifest.v1+json"
	if mode == "docker" || mode == "foreign" {
		var compressed bytes.Buffer
		gz := gzip.NewWriter(&compressed)
		if _, err := gz.Write(base); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		layers = []blobRef{blob("", compressed.Bytes()), blob("", b.Bytes())}
		media = ocilimits.DockerManifest
		for i := range layers {
			layers[i].Media = ocilimits.DockerLayer
		}
		if mode == "foreign" {
			layers[1].Media = "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
		}
	} else {
		layers = []blobRef{blob("layer.v1.tar", base), blob("layer.v1.tar+gzip", b.Bytes())}
	}
	diffs := []string{sha(base), sha(upper)}
	if mode == "wrong-diff" {
		diffs[1] = diffs[0]
	}
	if mode == "wrong-size" {
		layers[1].Size--
	}
	if mode == "wrong-digest" {
		layers[1].Digest = sha(nil)
	}
	if mode == "unknown" {
		layers[1].Media = oci + "layer.v1.tar+zstd"
	}
	arch := "amd64"
	if mode == "arm64" {
		arch = "arm64"
	}
	cfg := blob("config.v1+json", encode(map[string]any{"os": "linux", "architecture": arch, "rootfs": map[string]any{"type": "layers", "diff_ids": diffs}}))
	cfg.Media = ocilimits.Config(media)
	manifest := blob("manifest.v1+json", encode(map[string]any{"schemaVersion": 2, "mediaType": media, "config": cfg, "layers": layers}))
	manifest.Media = media
	refs := []string{file(layers[0]), file(layers[1])}
	if mode == "reordered" {
		refs[0], refs[1] = refs[1], refs[0]
	}
	entries = append(entries, entryT{name: "oci-layout", body: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		entryT{name: "index.json", body: encode(map[string]any{"schemaVersion": 2, "mediaType": oci + "index.v1+json", "manifests": []blobRef{manifest}})},
		entryT{name: "manifest.json", body: encode([]map[string]any{{"Config": file(cfg), "Layers": refs, "RepoTags": []string{}}})})
	if mode == "arm64" {
		entries = entries[:len(entries)-1]
	}
	return packed(t, entries...), manifest.Digest
}

func TestOfflineLayers(t *testing.T) {
	for _, mode := range []string{"valid", "reordered", "wrong-diff", "wrong-digest", "wrong-size", "unknown", "extra", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			data, id := layered(t, mode)
			a, _, err := OfflineImage(bytes.NewReader(data), id)
			if mode != "valid" {
				if err == nil || a != nil {
					t.Fatal("ambiguous layout accepted")
				}
				return
			}
			if err != nil || a.ID != id || a.Partial || len(a.Packages) != 1 || a.Packages[0].Name != "after" {
				t.Fatalf("incorrect overlay %+v %v", a, err)
			}
		})
	}
}

func TestLayerStructure(t *testing.T) {
	first := entryT{name: "etc/a", body: []byte("ok")}
	good := packed(t, first)
	for _, b := range [][]byte{
		good[:len(good)-512], append(bytes.Clone(good), good...), packed(t, first, first),
		packed(t, entryT{name: "../a"}), packed(t, entryT{name: "alias", typeflag: tar.TypeSymlink, link: "etc/a"}),
		packed(t, entryT{name: ".wh.file", body: []byte("bad")}), packed(t, first, entryT{name: "etc"}),
	} {
		if validTarLayer(b) {
			t.Fatal("ambiguous layer accepted")
		}
	}
}

func TestInventoryPlatformBoundary(t *testing.T) {
	data, id := layered(t, "arm64")
	n := int64(len(data))
	a, _, err := OfflineInventory(bytes.NewReader(data), id, "linux/arm64", 64<<20)
	if err != nil || a.Platform.Architecture != "arm64" || len(a.Packages) != 1 || a.Packages[0].Name != "after" {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		digest, platform string
		size             int64
	}{
		{id, "linux/amd64", n}, {id, "linux/arm64/v8", n}, {id, "windows/arm64", n}, {id, "linux/arm64", n - 1}, {"sha256:" + strings.Repeat("0", 64), "linux/arm64", n},
	} {
		if _, _, err := OfflineInventory(bytes.NewReader(data), tc.digest, tc.platform, tc.size); err == nil {
			t.Fatal(tc)
		}
	}
	if _, _, err := OfflineImage(bytes.NewReader(data), id); err == nil {
		t.Fatal("accepted inventory as fixed comparison")
	}
}

func TestOfflineSpool(t *testing.T) {
	for _, mode := range []string{"valid", "docker", "foreign", "reordered", "wrong-diff", "wrong-digest", "wrong-size", "unknown", "extra", "corrupt", "arm64", "cancel", "count", "tail", "short", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			data, id := layered(t, mode)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var p ocilimits.Policy
			switch mode {
			case "cancel":
				cancel()
			case "count":
				p.Layers = 1
			case "tail":
				data[len(data)-1] = 1
			case "short":
				data = data[:len(data)-512]
			case "overflow":
				p.ArchiveMiB = 193
			}
			a, _, err := OfflineFile(ctx, bytes.NewReader(data), int64(len(data)), id, "linux/amd64", p)
			if mode == "valid" || mode == "docker" {
				if err != nil || a.ID != id || a.Partial || len(a.Packages) != 1 || a.Packages[0].Name != "after" {
					t.Fatalf("inventory %+v %v", a, err)
				}
			} else if a != nil || err == nil {
				t.Fatal("invalid spool accepted")
			}
		})
	}
}
