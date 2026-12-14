package fileguard

import (
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestBoundedPrivatePublication(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vex")
	if err := Store(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	if b, err := Read(path, 3, true); err != nil || string(b) != "old" {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, 2, math.MaxInt64} {
		if _, err := Read(path, limit, true); err == nil {
			t.Fatal("bad limit accepted")
		}
	}
	fail := errors.New("encoder failed")
	if err := Replace(path, func(w io.Writer) error { _, _ = io.WriteString(w, "partial"); return fail }); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if got, err := os.ReadDir(dir); err != nil || len(got) != 1 {
		t.Fatal("staging leaked")
	}
	link := filepath.Join(dir, "redirect")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link, 3, false); err == nil {
		t.Fatal("read through link")
	}
	if err := Store(link, []byte("new")); err == nil {
		t.Fatal("followed redirect")
	}
	if b, err := Read(path, 3, true); err != nil || string(b) != "old" {
		t.Fatal("old bytes lost")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path, 3, true); err == nil {
		t.Fatal("exposed credential accepted")
	}
	if err := Store(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if b, err := Read(path, 3, true); err != nil || string(b) != "new" {
		t.Fatal("bad replacement")
	}
	if _, err := Directory(path); err == nil {
		t.Fatal("file accepted as directory")
	}
	if _, err := Read(dir, 3, true); err == nil {
		t.Fatal("directory accepted")
	}
}
