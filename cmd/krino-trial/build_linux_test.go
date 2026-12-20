package main

import (
	"os"
	"testing"
)

func TestSealedSources(t *testing.T) {
	t.Chdir(t.TempDir())
	data := []byte("application")
	if os.WriteFile("source.tar", data, 0400) != nil || os.Symlink("source.tar", "alias") != nil {
		t.Fatal("source setup")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	pin := checksum(data)
	if _, err := sealed(root, "source.tar", pin, 1024); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []struct {
		name, pin string
		max       int64
	}{
		{"source.tar", checksum(nil), 1024}, {"alias", pin, 1024}, {"source.tar", pin, 2}, {"missing", pin, 1024},
	} {
		if _, err := sealed(root, fail.name, fail.pin, fail.max); err == nil {
			t.Fatal(fail)
		}
	}
	if os.Chmod("source.tar", 0600) != nil {
		t.Fatal("permissions")
	}
	if _, err := sealed(root, "source.tar", pin, 1024); err == nil {
		t.Fatal("mutable input")
	}
	if os.Chmod("source.tar", 0400) != nil || os.Link("source.tar", "second") != nil {
		t.Fatal("link setup")
	}
	if _, err := sealed(root, "source.tar", pin, 1024); err == nil {
		t.Fatal("linked input")
	}
}

func TestBuildReservation(t *testing.T) {
	t.Chdir(t.TempDir())
	c := construction{pin: checksum([]byte("scope"))}
	if c.available() == nil || os.Mkdir("candidates", 0700) != nil || c.available() != nil {
		t.Fatal("candidate volume")
	}
	// An attempt with a missing project must consume its scope even on failure.
	if _, _, err := c.run(t.Context(), checksum(nil), nil); err == nil || c.available() == nil {
		t.Fatal("replayable reservation")
	}
	t.Setenv("KRINO_PROJECT_PIN", "")
	t.Setenv("KRINO_BUILD_PIN", c.pin)
	if _, err := configuredWorker(); err == nil {
		t.Fatal("scope without project")
	}
}
