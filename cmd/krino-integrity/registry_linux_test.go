package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Fixed inert fixture only. The disposable registry is loopback-only and
// closed before any isolated worker runs. No user image reference is accepted.
func fixture(t *testing.T) (dir, digest, layerPath string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/fixture/integrity:sample")
	must(t, err)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	data := []byte("Krino integrity test fixture\n")
	must(t, tw.WriteHeader(&tar.Header{Name: "note.txt", Mode: 0444, Size: int64(len(data))}))
	_, err = tw.Write(data)
	must(t, err)
	must(t, tw.Close())
	layer := static.NewLayer(buf.Bytes(), types.OCIUncompressedLayer)
	img, err := mutate.AppendLayers(empty.Image, layer)
	must(t, err)
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.OCIConfigJSON)
	hash, err := img.Digest()
	must(t, err)
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	opts := []remote.Option{remote.WithContext(ctx), remote.WithAuth(authn.Anonymous), remote.WithTransport(tr)}
	must(t, remote.Write(tag, img, opts...))
	pulled, err := remote.Image(tag.Context().Digest(hash.String()), opts...)
	must(t, err)
	dir = t.TempDir()
	must(t, layout.Path(dir).WriteImage(pulled))
	lh, err := layer.Digest()
	must(t, err)
	return dir, hash.String(), filepath.Join(dir, "blobs", "sha256", lh.Hex)
}

func TestRegistryIntegrity(t *testing.T) {
	dir, digest, layer := fixture(t)
	root, err := os.Open(dir)
	must(t, err)
	defer root.Close()
	r, err := verify(t.Context(), root, digest)
	must(t, err)
	if r.Manifest != digest || r.Objects != 3 || r.Bytes == 0 {
		t.Fatal(r)
	}
	content, err := os.ReadFile(layer)
	must(t, err)
	content[0] ^= 1
	must(t, os.WriteFile(layer, content, 0600))
	if _, err := verify(t.Context(), root, digest); err == nil {
		t.Fatal("accepted same-size substitution")
	}
	must(t, os.Remove(layer))
	if _, err := verify(t.Context(), root, digest); err == nil {
		t.Fatal("accepted missing layer")
	}
}

func TestContainerWorker(t *testing.T) {
	runtime := os.Getenv("KRINO_INTEGRITY_RUNTIME")
	if runtime == "" {
		t.Skip("separate container integration job")
	}
	if runtime != "podman" && runtime != "docker" {
		t.Fatal("unexpected test runtime")
	}
	image := os.Getenv("KRINO_INTEGRITY_IMAGE")
	if !regexp.MustCompile(`^(sha256:)?[a-f0-9]{64}$`).MatchString(image) {
		t.Fatal("local immutable image ID required")
	}
	dir, digest, layer := fixture(t)
	// Only generated inert files are shared with the container UID.
	must(t, filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0755)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("unexpected fixture entry")
		}
		return os.Chmod(p, 0644)
	}))
	run := func(uid string, valid bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		args := []string{"run", "--rm", "--pull=never", "--read-only", "--network=none", "--cap-drop=all", "--security-opt=no-new-privileges", "--user=" + uid + ":0", "--pids-limit=32", "--memory=128m", "--cpus=0.5"}
		mount := dir + ":/input:ro"
		if runtime == "podman" {
			args = append(args, "--read-only-tmpfs=false")
			mount += ",Z"
		}
		args = append(args, "--volume", mount, image, digest)
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, runtime, args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		if valid {
			var actual receipt
			if err != nil || json.Unmarshal(stdout.Bytes(), &actual) != nil || actual.Manifest != digest || actual.Objects != 3 || actual.Bytes <= 0 {
				t.Fatalf("worker failed (%v): %.500s", err, stderr.String())
			}
			t.Logf("verified %d objects at UID %s", actual.Objects, uid)
		} else if err == nil || stdout.Len() != 0 || !strings.Contains(stderr.String(), "blob integrity failure") {
			t.Fatalf("expected integrity rejection, got %v: %.500s", err, stderr.String())
		}
	}
	run("65532", true)
	run("12345", true)
	f, err := os.OpenFile(layer, os.O_WRONLY, 0)
	must(t, err)
	_, err = f.WriteAt([]byte{255}, 0)
	must(t, err)
	must(t, f.Close())
	run("12345", false)
}
