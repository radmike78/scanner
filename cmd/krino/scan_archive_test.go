package main

import (
	"archive/tar"
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// An image saved to a file is named by where the file is, and "here" is a
// place: krino scan docker-archive:image.tar has to work from the folder
// the file is in. It used to be refused as an invalid registry name,
// because the file's path was checked as one before it was opened.
func TestScanTakesASavedImageByARelativePath(t *testing.T) {
	var files bytes.Buffer
	tw := tar.NewWriter(&files)
	for name, body := range map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.19.1\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.4_git20230717-r4\nA:x86_64\n\n",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(files.Bytes())), nil })
	if err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tag, _ := name.NewTag("localhost/app:test")
	if err := tarball.WriteToFile(filepath.Join(dir, "image.tar"), tag, img); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)

	// No advisory data and no network: the scan reads the image and then
	// stops for want of data. Getting that far is what is being tested.
	err = run([]string{"scan", "docker-archive:image.tar", "--db", "empty", "--offline", "--format", "json", "--output", "out.json"})
	if err == nil || !strings.Contains(err.Error(), "no advisory data") {
		t.Fatalf("a saved image named by a relative path: %v", err)
	}
}
