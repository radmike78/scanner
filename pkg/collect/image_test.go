package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// layer builds an in-memory layer from a path→contents map, so layer stacking
// can be tested without a registry.
func layer(t *testing.T, files map[string]string) v1.Layer {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	l, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(b)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestALaterLayerReplacesAnEarlierFile(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{"var/lib/dpkg/status": "Package: old\nStatus: install ok installed\nVersion: 1.0\n"}),
		layer(t, map[string]string{"var/lib/dpkg/status": "Package: new\nStatus: install ok installed\nVersion: 2.0\n"}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files["var/lib/dpkg/status"]); !bytes.Contains([]byte(got), []byte("new")) {
		t.Fatalf("flattened status = %q, want the later layer to win", got)
	}
}

func TestWhiteoutsDeleteFilesTheRuntimeWouldNotSee(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{"app/package-lock.json": `{"lockfileVersion":3,"packages":{}}`}),
		layer(t, map[string]string{"app/.wh.package-lock.json": ""}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["app/package-lock.json"]; ok {
		t.Fatal("a whiteout-deleted file survived: the scan would report packages that are not in the image")
	}
}

func TestOpaqueWhiteoutsClearADirectory(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{
			"app/package-lock.json":   `{"lockfileVersion":3,"packages":{}}`,
			"other/package-lock.json": `{"lockfileVersion":3,"packages":{}}`,
		}),
		layer(t, map[string]string{"app/.wh..wh..opq": ""}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["app/package-lock.json"]; ok {
		t.Fatal("an opaque whiteout did not clear its directory")
	}
	if _, ok := files["other/package-lock.json"]; !ok {
		t.Fatal("an opaque whiteout cleared a directory it does not cover")
	}
}

func TestOnlyInterestingFilesAreKept(t *testing.T) {
	files, err := flatten([]v1.Layer{
		layer(t, map[string]string{
			"var/lib/dpkg/status": "Package: x\nStatus: install ok installed\nVersion: 1\n",
			"usr/bin/huge-binary": "not read into memory",
			"etc/hostname":        "ignored",
		}),
	}, DefaultMaxLayerBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("kept %d files, want only the package database: walking an image must stay bounded", len(files))
	}
}
