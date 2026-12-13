package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAttachCmd(t *testing.T) {
	dir := t.TempDir()
	base, input, out := filepath.Join(dir, "base"), filepath.Join(dir, "input"), filepath.Join(dir, "out")
	const snapshot = `{"schema":"krino.snapshot/v1","captured_at":"2026-12-13T00:00:00Z","assets":[{"id":"a","application":"Accounting","kind":"physical","expected":["native"],"runs":[]}]}`
	collection := fmt.Sprintf(`{"schema":"krino.collection/v1","snapshot_sha256":"%x","items":[{"asset":"a","guest":{"source":"rack","id":"a","platform":"physical","os":"linux","release":"9","installed":[{"name":"test","version":"1"}]}}]}`, sha256.Sum256([]byte(snapshot)))
	for path, data := range map[string]string{base: snapshot, input: collection} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(in, path string) error {
		return attachCmd([]string{"--snapshot", base, "--input", in, "--output", path})
	}
	if err := run(input, out); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm()&0077 != 0 {
		t.Fatal("insecure permissions")
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), "collection_sha256") || run(input, out) == nil {
		t.Fatal("publication")
	}
	if err := os.Symlink(input, input+"-link"); err == nil && run(input+"-link", out+"-2") == nil {
		t.Fatal("symlink accepted")
	}
}
