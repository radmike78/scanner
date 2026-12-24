package collect

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/radmike78/scanner/pkg/asset"
)

// An image that was just built and is in no registry yet can be scanned from
// the file "podman save" writes. That is what lets a fix be proved before
// anyone decides to publish it.
func TestAnImageSavedToAFileCanBeScanned(t *testing.T) {
	img, err := mutate.AppendLayers(empty.Image, layer(t, map[string]string{
		"etc/os-release":        "ID=alpine\nVERSION_ID=3.19.1\n",
		"lib/apk/db/installed":  "P:musl\nV:1.2.4_git20230717-r4\nA:x86_64\n\nP:busybox\nV:1.36.1-r15\nA:x86_64\n\n",
		"etc/alpine-release":    "3.19.1\n",
		"usr/local/bin/app.txt": "not interesting\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	img, err = mutate.ConfigFile(img, &v1.ConfigFile{OS: "linux", Architecture: "amd64", Config: v1.Config{User: "1001"},
		RootFS: v1.RootFS{Type: "layers", DiffIDs: mustDiffIDs(t, img)}})
	if err != nil {
		t.Fatal(err)
	}
	tag, _ := name.NewTag("localhost/krino-candidate/app:test")
	path := filepath.Join(t.TempDir(), "candidate.tar")
	if err := tarball.WriteToFile(path, tag, img); err != nil {
		t.Fatal(err)
	}
	// A saved image is named by its image ID, as "podman images" names it.
	want, _ := img.ConfigName()

	a, err := Image(context.Background(), ArchivePrefix+path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a.Source.Digest != want.String() || a.Source.Collector != asset.CollectorLocalStore || a.Source.Reference != ArchivePrefix+path {
		t.Errorf("source = %+v, want image ID %s read from the file", a.Source, want)
	}
	if a.Kind != asset.KindContainerImage || a.User != "1001" || a.Platform.Distro != "alpine" {
		t.Errorf("asset = kind %s, user %q, distro %q", a.Kind, a.User, a.Platform.Distro)
	}
	names := map[string]bool{}
	for _, p := range a.Packages {
		names[p.Name] = true
	}
	if !names["musl"] || !names["busybox"] {
		t.Errorf("packages = %v", names)
	}

	if _, ok := ArchivePath("registry.example/app:1"); ok {
		t.Error("a registry reference was taken for a file")
	}
	for _, ref := range []string{ArchivePrefix, ArchivePrefix + filepath.Join(t.TempDir(), "missing.tar")} {
		if _, err := Image(context.Background(), ref, Options{}); err == nil || !strings.Contains(err.Error(), "file") && !strings.Contains(err.Error(), "archive") {
			t.Errorf("%q: err = %v", ref, err)
		}
	}
}

func mustDiffIDs(t *testing.T, img v1.Image) []v1.Hash {
	t.Helper()
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	var out []v1.Hash
	for _, l := range layers {
		d, err := l.DiffID()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}
