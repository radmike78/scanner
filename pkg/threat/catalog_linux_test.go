package threat

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedCatalogCustody(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	pin := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	k, e := pin("kev"), pin("epss")
	count := 0
	fetch := func(ctx context.Context, url string) (io.ReadCloser, error) {
		count++
		switch url {
		case KEVURL:
			return io.NopCloser(strings.NewReader("kev")), nil
		case EPSSURL:
			return io.NopCloser(strings.NewReader("epss")), nil
		default:
			t.Fatal("unexpected destination")
			return nil, nil
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, pins := range [][2]string{{k, "unapproved"}, {k, k}, {"", ""}} {
		if _, _, err := cacheCatalogs(ctx, root, pins[0], pins[1], fetch); err == nil || count != 0 {
			t.Fatal("network before preflight")
		}
	}
	if _, _, err := cacheCatalogs(ctx, root, e, k, fetch); err == nil {
		t.Fatal("mixed sources")
	}
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
	count = 0
	for range 2 {
		a, b, err := cacheCatalogs(ctx, root, k, e, fetch)
		if err != nil || a != filepath.Join(root, "kev-"+k) || b != filepath.Join(root, "epss-"+e) || count != 2 {
			t.Fatal("download or offline reuse", err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "kev-"+k), []byte("replaced"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cacheCatalogs(ctx, root, k, e, fetch); err == nil || count != 2 {
		t.Fatal("overwrote corruption")
	}
	if verifyCatalogBytes(ctx, strings.NewReader("kev"), io.Discard, k, 2) == nil {
		t.Fatal("oversize")
	}
	cancel()
	if _, _, err := cacheCatalogs(ctx, root, "", e, fetch); err == nil {
		t.Fatal("cancelled")
	}
}
