package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	audit "github.com/radmike78/scanner/internal/imageaudit"
)

func TestRetainPrivateOriginals(t *testing.T) {
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("private")
	}
	key := filepath.Join(t.TempDir(), "key")
	var secret [32]byte
	rand.Read(secret[:])
	if err := os.WriteFile(key, secret[:], 0600); err != nil {
		t.Fatal(err)
	}
	inventory, report := []byte("example inventory bytes"), []byte("private report bytes")
	sha := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	r := &audit.Result{Inventory: sha(inventory), Runs: []audit.Run{{Engine: "krino", Source: sha(report), Status: "partial"}, {Engine: "trivy", Status: "unavailable"}}, Expires: time.Now().Add(time.Minute), Request: audit.Selection{Policy: sha(nil), Image: audit.Image{Digest: "sha256:" + sha(report)}}}
	snapshot := []byte("snapshot")
	put := func(ctx context.Context, items ...[]byte) error {
		var buf bytes.Buffer
		for _, b := range items {
			if err := json.MarshalWrite(&buf, b); err != nil {
				t.Fatal(err)
			}
			buf.WriteByte('\n')
		}
		return retain(ctx, jsontext.NewDecoder(&buf), r, snapshot, dir, key)
	}
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if put(cancelCtx, inventory, report) == nil || put(t.Context(), inventory) == nil || put(t.Context(), report, inventory) == nil || put(t.Context(), inventory, report, report) == nil {
		t.Fatal("incomplete, cancelled or substituted")
	}
	if e := put(t.Context(), inventory, report); e != nil {
		t.Fatal(e)
	}
	if put(t.Context(), inventory, report) == nil {
		t.Fatal("overwritten")
	}
	path := filepath.Join(dir, sha(snapshot))
	saved, e := os.ReadFile(path)
	if e != nil || bytes.Contains(saved, report) || bytes.Contains(saved, inventory) {
		t.Fatal("plaintext")
	}
	if archivePass(t.Context(), nil, r, path, key, strings.Repeat("a", 64), "") == nil {
		t.Fatal("snapshot substitution")
	}
	saved[len(saved)-1] ^= 1
	if os.WriteFile(path, saved, 0600) != nil || archivePass(t.Context(), nil, r, path, key, sha(snapshot), "") == nil {
		t.Fatal("modified capture")
	}
}
