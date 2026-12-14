package child

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProgramDirectoryTrust(t *testing.T) {
	dir := t.TempDir()
	full := filepath.Join(dir, "fixture")
	if err := os.WriteFile(full, []byte("inert"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(full); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if _, err := Resolve("fixture"); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if _, err := Resolve("fixture"); err == nil {
		t.Fatal("current directory selected via absolute PATH")
	}
	other := t.TempDir()
	alias := filepath.Join(other, "alias")
	if err := os.Symlink(full, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{full, alias} {
		if _, err := Resolve(p); err == nil {
			t.Fatal("shared writable executable directory")
		}
	}
}
