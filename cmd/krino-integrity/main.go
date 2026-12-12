// Command krino-integrity verifies a pinned set of local OCI blobs.
// The worker has no registry client, shell, plug-ins or extraction step.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	maxManifest        = 1 << 20
	maxBlobs           = 128
	maxTotal     int64 = 2 << 30
	manifestType       = "application/vnd.oci.image.manifest.v1+json"
	configType         = "application/vnd.oci.image.config.v1+json"
	tarType            = "application/vnd.oci.image.layer.v1.tar"
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type descriptor struct {
	MediaType string   `json:"mediaType"`
	Digest    string   `json:"digest"`
	Size      *int64   `json:"size"`
	URLs      []string `json:"urls"`
	Data      []byte   `json:"data"`
}
type manifest struct {
	Schema       int          `json:"schemaVersion"`
	MediaType    string       `json:"mediaType"`
	Config       descriptor   `json:"config"`
	Layers       []descriptor `json:"layers"`
	Subject      *descriptor  `json:"subject"`
	ArtifactType string       `json:"artifactType"`
}
type receipt struct {
	Manifest string `json:"manifest_digest"`
	Objects  int    `json:"verified_objects"`
	Bytes    int64  `json:"verified_bytes"`
}

// Read through the same descriptor used for the size and file type check.
// Retain only the bounded manifest. Never follow URLs or unpack any layer.
func hashBlob(ctx context.Context, root *os.File, digest string, size int64, buf []byte, copyTo io.Writer) (int64, error) {
	if !digestPattern.MatchString(digest) {
		return 0, errors.New("invalid digest")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f, err := openBlob(root, strings.TrimPrefix(digest, "sha256:"))
	if err != nil {
		return 0, errors.New("blob unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || (size < 0 && info.Size() > maxManifest) || (size >= 0 && info.Size() != size) {
		return 0, errors.New("invalid blob type or length")
	}
	hash := sha256.New()
	out := io.MultiWriter(hash, copyTo)
	remaining := info.Size()
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		part := buf[:min(int64(len(buf)), remaining)]
		if _, err := io.ReadFull(f, part); err != nil {
			return 0, errors.New("short read")
		}
		if _, err := out.Write(part); err != nil {
			return 0, errors.New("cannot hash blob")
		}
		remaining -= int64(len(part))
	}
	if n, err := f.Read(buf[:1]); n != 0 || err != io.EOF || fmt.Sprintf("sha256:%x", hash.Sum(nil)) != digest {
		return 0, errors.New("blob integrity failure")
	}
	return info.Size(), nil
}

func verify(ctx context.Context, root *os.File, digest string) (receipt, error) {
	var raw strings.Builder
	buf := make([]byte, 128<<10)
	n, err := hashBlob(ctx, root, digest, -1, buf, &raw)
	if err != nil {
		return receipt{}, err
	}
	// Bound token count before allocating typed descriptor arrays.
	dec := jsontext.NewDecoder(strings.NewReader(raw.String()))
	for n := 0; ; n++ {
		_, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || n >= 8192 || dec.StackDepth() > 16 {
			return receipt{}, errors.New("invalid or oversized manifest structure")
		}
	}
	var m manifest
	if json.Unmarshal([]byte(raw.String()), &m) != nil || m.Schema != 2 || m.MediaType != manifestType || m.Config.MediaType != configType || m.Subject != nil || m.ArtifactType != "" || m.Layers == nil || len(m.Layers) > maxBlobs {
		return receipt{}, errors.New("unsupported OCI image manifest")
	}
	for _, l := range m.Layers {
		if l.MediaType != tarType && l.MediaType != tarType+"+gzip" && l.MediaType != tarType+"+zstd" {
			return receipt{}, errors.New("unsupported layer type")
		}
	}
	total := n
	objects := map[string]int64{digest: n}
	for _, d := range append([]descriptor{m.Config}, m.Layers...) {
		if d.Size == nil || *d.Size <= 0 || d.Data != nil || d.URLs != nil || !digestPattern.MatchString(d.Digest) {
			return receipt{}, errors.New("invalid local descriptor")
		}
		if prior, ok := objects[d.Digest]; ok {
			if *d.Size != prior {
				return receipt{}, errors.New("conflicting blob sizes")
			}
			continue
		}
		if *d.Size > maxTotal-total {
			return receipt{}, errors.New("artifact exceeds byte budget")
		}
		objects[d.Digest] = *d.Size
		total += *d.Size
	}
	for id, size := range objects {
		if id != digest {
			if _, err := hashBlob(ctx, root, id, size, buf, io.Discard); err != nil {
				return receipt{}, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return receipt{}, err
	}
	return receipt{digest, len(objects), total}, nil
}

func execute(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 || !digestPattern.MatchString(args[0]) {
		return errors.New("expected one SHA-256 manifest digest")
	}
	if err := isolation(); err != nil {
		return err
	}
	root, err := os.Open("/input")
	if err != nil {
		return errors.New("input unavailable")
	}
	defer root.Close()
	result, err := verify(ctx, root, args[0])
	if err != nil {
		return err
	}
	return json.MarshalWrite(out, result)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := execute(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "integrity check failed:", err)
		os.Exit(1)
	}
}
