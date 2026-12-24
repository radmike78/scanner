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

// What is installed under node_modules is listed, whether or not a lockfile
// came with it: npm's own packages, a tool installed globally, an
// application copied in without its lockfile.
func TestInstalledNodePackagesAreListed(t *testing.T) {
	img, err := mutate.AppendLayers(empty.Image, layer(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.19.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.4_git20230717-r4\nA:x86_64\n\n",
		// Installed, no lockfile.
		"usr/local/lib/node_modules/npm/package.json":                                       `{"name":"npm","version":"10.8.2"}`,
		"usr/local/lib/node_modules/npm/node_modules/brace-expansion/package.json":          `{"name":"brace-expansion","version":"2.0.1"}`,
		"usr/local/lib/node_modules/npm/node_modules/@sigstore/core/package.json":           `{"name":"@sigstore/core","version":"1.1.0"}`,
		"usr/local/lib/node_modules/npm/node_modules/minimatch/node_modules/x/package.json": `{"name":"x","version":"1.0.0"}`,
		// In a lockfile and installed: one entry, both places.
		"app/package-lock.json":                `{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}`,
		"app/node_modules/lodash/package.json": `{"name":"lodash","version":"4.17.20"}`,
		// Not installed packages.
		"app/package.json":                          `{"name":"app","version":"1.0.0"}`,
		"app/node_modules/lodash/test/package.json": `{"name":"fixture","version":"9.9.9"}`,
		"app/node_modules/renamed/package.json":     `{"name":"something-else","version":"1.0.0"}`,
		"app/node_modules/broken/package.json":      `not json`,
		"app/node_modules/.bin/package.json":        `{"name":".bin","version":"1.0.0"}`,
		"app/node_modules/@scope/package.json":      `{"name":"@scope","version":"1.0.0"}`,
		"app/not_node_modules/thing/package.json":   `{"name":"thing","version":"1.0.0"}`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	tag, _ := name.NewTag("localhost/krino-candidate/node:test")
	path := filepath.Join(t.TempDir(), "node.tar")
	if err := tarball.WriteToFile(path, tag, img); err != nil {
		t.Fatal(err)
	}
	a, err := Image(context.Background(), ArchivePrefix+path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, p := range a.Packages {
		if p.Type == "npm" {
			if _, twice := got[p.Name+"@"+p.Version]; twice {
				t.Errorf("%s@%s is listed twice", p.Name, p.Version)
			}
			got[p.Name+"@"+p.Version] = p.Locations
		}
	}
	for _, want := range []string{"npm@10.8.2", "brace-expansion@2.0.1", "@sigstore/core@1.1.0", "x@1.0.0", "lodash@4.17.20"} {
		if got[want] == nil {
			t.Errorf("%s is installed and was not listed: %v", want, got)
		}
	}
	if len(got) != 5 {
		t.Errorf("listed %d packages, want 5: %v", len(got), got)
	}
	if at := strings.Join(got["lodash@4.17.20"], " "); !strings.Contains(at, "package-lock.json") || !strings.Contains(at, "node_modules/lodash/package.json") {
		t.Errorf("lodash is in the lockfile and installed, and was found in %q", at)
	}
	if len(a.Gaps) != 0 {
		t.Errorf("a broken manifest among installed packages is not a gap: %v", a.Gaps)
	}
}
