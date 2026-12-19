package collect

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/ocilimits"
)

// Generate inert layers incrementally. No network, image runtime or host data.
func TestLargePrivateSpool(t *testing.T) {
	if os.Getenv("KRINO_LARGE_SPOOL") != "1" {
		t.Skip("opt in with 80 MiB free temporary storage")
	}
	f, err := os.CreateTemp(t.TempDir(), "spool-")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	defer f.Close()
	sum := func(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
	encode := func(x any) []byte { b, e := json.Marshal(x, json.Deterministic(true)); must(e); return b }
	tw := tar.NewWriter(f)
	put := func(name string, b []byte) {
		must(tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(b)), Mode: 0600, Format: tar.FormatUSTAR}))
		_, e := tw.Write(b)
		must(e)
	}
	blob := func(kind string, b []byte) blobRef {
		id := sum(b)
		put("blobs/"+strings.Replace(id, ":", "/", 1), b)
		return blobRef{id, ocilimits.OCI + kind, len(b)}
	}
	var layers []blobRef
	var diffs []string
	var expanded int
	payload := bytes.Repeat([]byte{1}, 4<<20)
	for i := range 18 {
		b := packed(t, entryT{name: fmt.Sprintf("data/payload%d", i), body: payload})
		if i == 0 {
			b = packed(t, entryT{name: "var/lib/dpkg/status", body: []byte("Package: example\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n")})
		}
		d := blob("layer.v1.tar", b)
		expanded += len(b)
		layers = append(layers, d)
		diffs = append(diffs, d.Digest)
	}
	cfg := blob("config.v1+json", encode(map[string]any{"architecture": "amd64", "os": "linux", "rootfs": map[string]any{"type": "layers", "diff_ids": diffs}}))
	doc := blob("manifest.v1+json", encode(map[string]any{"mediaType": ocilimits.OCI + "manifest.v1+json", "schemaVersion": 2, "layers": layers, "config": cfg}))
	put("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	put("index.json", encode(map[string]any{"schemaVersion": 2, "mediaType": ocilimits.OCI + "index.v1+json", "manifests": []blobRef{doc}}))
	must(tw.Close())
	size, e := f.Seek(0, io.SeekEnd)
	must(e)
	for i, p := range []ocilimits.Policy{{}, {ArchiveMiB: 70, ExpandedMiB: 70}, {ArchiveMiB: 70, Layers: 18}, {ArchiveMiB: 70, ExpandedMiB: 70, Layers: 18}} {
		start := time.Now()
		a, _, e := OfflineFile(t.Context(), f, size, doc.Digest, "linux/amd64", p)
		t.Logf("archive=%d expanded=%d layers=%d policy=%+v inventory=%v duration=%s", size, expanded, len(layers), p, e == nil, time.Since(start))
		if i < 3 {
			if e == nil {
				t.Fatal("insufficient policy accepted")
			}
			continue
		}
		must(e)
		if len(a.Packages) != 1 || a.Packages[0].Name != "example" {
			t.Fatal("missing inventory")
		}
	}
}
