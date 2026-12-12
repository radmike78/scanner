package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestControls(t *testing.T) {
	const status = "CapInh: 0\nCapPrm: 0\nCapEff: 0\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: 1\nSeccomp: 2"
	if !restricted(status) || !limited("50000 100000\n", "134217728\n") {
		t.Fatal("expected bounded profile")
	}
	for line := range strings.SplitSeq(status, "\n") {
		field, _, _ := strings.Cut(line, ":")
		for _, replace := range []string{"", field + ": 4", field + ": invalid"} {
			if restricted(strings.Replace(status, line, replace, 1)) {
				t.Fatal(field)
			}
		}
	}
	for _, bad := range [][2]string{{"max 100000", "1024"}, {"50001 100000", "1024"}, {"0 0", "1"}, {"10 20", "max"}, {"10 20", "134217729"}, {"10 20", "0"}, {"", ""}} {
		if limited(bad[0], bad[1]) {
			t.Fatal(bad)
		}
	}
}

func TestLocalBlobs(t *testing.T) {
	dir := t.TempDir()
	blobs := filepath.Join(dir, "blobs", "sha256")
	must(t, os.MkdirAll(blobs, 0700))
	root, err := os.Open(dir)
	must(t, err)
	defer root.Close()
	put := func(s string) string {
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(s)))
		must(t, os.WriteFile(filepath.Join(blobs, hash), []byte(s), 0600))
		return "sha256:" + hash
	}
	config := put("{}")
	layer := put("abc")
	desc := fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":3}`, tarType, layer)
	manifestFor := func(layers string) string {
		return fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"size":2,"digest":%q},"layers":[%s]}`, manifestType, configType, config, layers)
	}
	raw := manifestFor(desc + "," + desc)
	digest := put(raw)
	got, err := verify(t.Context(), root, digest)
	must(t, err)
	if got.Objects != 3 || got.Bytes != int64(len(raw)+5) {
		t.Fatal(got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, err := verify(ctx, root, digest); !errors.Is(err, context.Canceled) || r != (receipt{}) {
		t.Fatal(err, r)
	}
	reject := func(t *testing.T, id string) {
		t.Helper()
		if r, err := verify(t.Context(), root, id); err == nil || r != (receipt{}) {
			t.Fatalf("unexpected success or partial receipt %v", r)
		}
	}
	reject(t, "../"+digest)
	for name, s := range map[string]string{
		"path":      strings.Replace(raw, layer, "../../file", 1),
		"urls":      strings.Replace(raw, `"size":3`, `"size":3,"urls":["https://invalid.example"]`, 1),
		"inline":    strings.Replace(raw, `"size":3`, `"size":3,"data":"YWJj"`, 1),
		"duplicate": strings.Replace(raw, `"size":3`, `"size":3,"size":3`, 1),
		"conflict":  strings.Replace(raw, `"size":3`, `"size":2`, 1),
		"length":    strings.ReplaceAll(raw, `"size":3`, `"size":4`),
		"type":      strings.Replace(raw, tarType, "unsupported", 1),
		"budget":    strings.ReplaceAll(raw, `"size":3`, `"size":2147483648`),
		"many":      manifestFor(strings.Repeat(desc+",", maxBlobs) + desc),
		"depth":     strings.Replace(raw, `"schemaVersion"`, `"x":`+strings.Repeat("[", 17)+strings.Repeat("]", 17)+`,"schemaVersion"`, 1),
		"tokens":    strings.Replace(raw, `"schemaVersion"`, `"x":[`+strings.Repeat("0,", 8192)+`0],"schemaVersion"`, 1),
		"bytes":     raw + strings.Repeat(" ", maxManifest),
	} {
		id := put(s)
		t.Run(name, func(t *testing.T) { reject(t, id) })
	}
	file := filepath.Join(blobs, strings.TrimPrefix(layer, "sha256:"))
	must(t, os.Rename(file, file+".real"))
	must(t, os.Symlink(filepath.Base(file)+".real", file))
	reject(t, digest)
	must(t, os.Remove(file))
	must(t, syscall.Mkfifo(file, 0600))
	reject(t, digest)
}
