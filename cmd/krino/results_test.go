package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateResultsExport(t *testing.T) {
	input := "../../testdata/results.json"
	dir := t.TempDir()
	dest := filepath.Join(dir, "snapshot.json")
	var out bytes.Buffer
	run := func(args ...string) error { out.Reset(); return importResultsCmd(&out, args) }
	err := run("--input", input, "--output", dest, "--require-complete")
	if err == nil || !strings.Contains(err.Error(), "incomplete coverage for 3") || out.Len() != 0 {
		t.Fatal(err, out.Len())
	}
	data, err := os.ReadFile(dest)
	if err != nil || !bytes.Contains(data, []byte("krino.snapshot/v1")) {
		t.Fatal(err)
	}
	if info, err := os.Stat(dest); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("insecure output mode")
	}
	if err = run("--input", input); err != nil || !bytes.Equal(data, out.Bytes()) {
		t.Fatal("stdout and file differ", err)
	}
	link := filepath.Join(dir, "redirect")
	if err := os.Symlink(dest, link); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"--input", dir}, {"--input", link}, {"--input", input, "--output", dest}, {"--input", input, "--output", link}, {"--input", input, "extra"}} {
		if err = run(args...); err == nil || out.Len() != 0 {
			t.Fatal("accepted unsafe request")
		}
	}
	after, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(data, after) {
		t.Fatal("existing snapshot modified")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Fatal("leftover temporary files")
	}
	if err := reportCmd(&out, []string{"--snapshot", dest, "--format", "html", "--application", "Demo checkout", "--require-complete"}); err != nil || !strings.Contains(out.String(), "Source SHA-256") {
		t.Fatal("missing source fingerprint", err)
	}
}
