package enginecheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPinnedImage(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sample")
	blob := []byte("fixed data")
	p := probe{spec: tool{"sample", "", fmt.Sprintf("%x", sha256.Sum256(blob)), int64(len(blob))}}
	check := func(want string) {
		t.Helper()
		if status := p.load(context.Background(), dir); status != want {
			t.Fatalf("got %q, want %q", status, want)
		}
	}
	check("unavailable")
	if err := syscall.Mkfifo(file, 0700); err != nil {
		t.Fatal(err)
	}
	check("invalid_executable")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", file); err != nil {
		t.Fatal(err)
	}
	check("unreadable")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(file, data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write(blob[:2])
	check("invalid_executable")
	write([]byte("wrong data"))
	check("digest_mismatch")
	write(blob)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p.load(ctx, dir) != "cancelled" || p.image != nil {
		t.Fatal("retained cancelled read")
	}
	check("")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	write([]byte("wrong data"))
	check("")
	if !bytes.Equal(p.image, blob) {
		t.Fatal("verified bytes changed after file replacement")
	}
	p.image = nil
	check("digest_mismatch")
}

func TestBoundedVersionOutput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := output{stop: cancel}
	if _, err := out.Write(make([]byte, outputLimit)); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Write([]byte("a")); err == nil || !out.exceeded || ctx.Err() == nil || out.buf.Len() != outputLimit {
		t.Fatal("output not capped")
	}
	for _, tc := range []struct{ name, version, ok string }{
		{"krino", "1", "1"}, {"trivy", "2", "Version: 2"}, {"grype", "3", "Application: grype\nVersion: 3"}, {"clairctl", "4", "clairctl version v4 (claircore v1.5.48)"},
	} {
		spec := tool{name: tc.name, version: tc.version}
		if !matches(spec, []byte(tc.ok)) || matches(spec, []byte(tc.ok+"x")) || matches(spec, []byte("diagnostic\n"+tc.ok)) {
			t.Fatal(tc.name)
		}
	}
}

func TestContainerCeilings(t *testing.T) {
	o := testOptions(t)
	o.Parallel = 4
	boundByQuota(&o, "200000 100000", "4294967296")
	if o.Parallel != 2 || o.MemoryMiB != 4096 {
		t.Fatal(o)
	}
	boundByQuota(&o, "max 100000", "max")
	if o.Parallel != 2 || o.MemoryMiB != 4096 {
		t.Fatal(o)
	}
	boundByQuota(&o, "50000 100000", "268435456")
	if _, err := o.slots(); o.Parallel != 1 || err == nil {
		t.Fatal("ignored container ceiling")
	}
}
