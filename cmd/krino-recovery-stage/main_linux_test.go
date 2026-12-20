package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radmike78/scanner/internal/platform"
)

// Synthetic format tests. scripts/test_recovery_stage.sh exercises the actual
// platform, a PostgreSQL dump and an isolated PostgreSQL restore.
func fixture(t *testing.T) options {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"media", "keys", "dest"} {
		if e := os.Mkdir(filepath.Join(root, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	o := options{media: filepath.Join(root, "media"), out: filepath.Join(root, "dest"), key: filepath.Join(root, "keys", "signer.pem"), tenant: "blue", mib: 2}
	put := func(name string, b []byte) string {
		p := filepath.Join(o.media, name)
		if e := os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	audit := []byte("krino.audit/v1 blue\n" + `{"seq":7,"occurred":"2026-12-10T12:00:00Z","actor":"manager","action":"registered","job":null}` + "\n")
	anchor, e := json.Marshal(platform.Anchor{Schema: "krino.audit/v1", Tenant: o.tenant, Count: 1, Last: 7, SHA256: fmt.Sprintf("%x", sha256.Sum256(audit))})
	if e != nil {
		t.Fatal(e)
	}
	set := platform.RecoverySet{
		Tenant: o.tenant, Audit: put("audit.log", audit), Checkpoint: put("checkpoint.json", anchor),
		Dump: put("database.dump", append([]byte("PGDMP"), bytes.Repeat([]byte("x"), 1<<20)...)),
	}
	raw, e := set.Manifest(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	put("manifest.json", raw)
	o.pin = fmt.Sprintf("%x", sha256.Sum256(raw))
	pub, secret, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(o.key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0400); e != nil {
		t.Fatal(e)
	}
	put("manifest.sig", ed25519.Sign(secret, raw))
	return o
}

func TestPrivateRecoveryStage(t *testing.T) {
	o := fixture(t)
	if e := os.WriteFile(filepath.Join(o.media, "extra"), []byte("do not copy"), 0600); e != nil {
		t.Fatal(e)
	}
	status := make(chan error, 2)
	for range 2 {
		go func() { status <- o.run(t.Context()) }()
	}
	first, second := <-status, <-status
	if (first == nil) == (second == nil) {
		t.Fatalf("expected one successful reservation, got %v and %v", first, second)
	}
	if o.run(t.Context()) == nil {
		t.Fatal("overwrote staged backup")
	}
	dst := filepath.Join(o.out, o.pin, "set")
	if err := o.verify(t.Context(), dst); err != nil {
		t.Fatal(err)
	}
	files, e := os.ReadDir(dst)
	if e != nil || len(files) != 5 {
		t.Fatal(e, files)
	}
	for _, f := range files {
		info, e := f.Info()
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 {
			t.Fatal("unexpected permissions")
		}
		input, e := os.ReadFile(filepath.Join(o.media, f.Name()))
		if e != nil {
			t.Fatal(e)
		}
		cloned, e := os.ReadFile(filepath.Join(dst, f.Name()))
		if e != nil || !bytes.Equal(input, cloned) {
			t.Fatal("staged bytes differ")
		}
	}
	if e := os.WriteFile(filepath.Join(o.media, "database.dump"), []byte("PGDMPnew"), 0600); e != nil {
		t.Fatal(e)
	}
	if o.verify(t.Context(), o.media) == nil || o.verify(t.Context(), dst) != nil {
		t.Fatal("copy aliased original dump")
	}
}

func TestRejectedSets(t *testing.T) {
	for _, name := range []string{"tenant", "pin", "cancel", "key", "capacity", "zero", "over", "input_alias", "nested", "hardlink", "symlink", "mode", "manifest.json", "manifest.sig", "database.dump", "checkpoint.json", "audit.log"} {
		t.Run(name, func(t *testing.T) {
			o := fixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dest := o.out
			path := filepath.Join(o.media, "database.dump")
			var err error
			switch name {
			case "tenant":
				o.tenant = "green"
			case "pin":
				o.pin = strings.Repeat("0", 64)
			case "cancel":
				cancel()
			case "key":
				o.key = fixture(t).key
			case "capacity":
				o.mib = 1
			case "zero":
				o.mib = 0
			case "over":
				o.mib = 8193
			case "input_alias":
				o.out = o.media
			case "nested":
				o.out = filepath.Join(o.media, "out")
				err = os.Mkdir(o.out, 0700)
			case "hardlink":
				err = os.Link(path, path+".extra")
			case "symlink":
				if e := os.Rename(path, path+".bak"); e != nil {
					t.Fatal(e)
				}
				err = os.Symlink(path+".bak", path)
			case "mode":
				err = os.Chmod(path, 0644)
			default:
				err = os.WriteFile(filepath.Join(o.media, name), []byte("damaged"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if o.run(ctx) == nil {
				t.Fatal("unauthorized set accepted")
			}
			if files, e := os.ReadDir(dest); e != nil || len(files) != 0 {
				t.Fatal("created output for unapproved media")
			}
		})
	}
}

func TestShortOrGrowingCopy(t *testing.T) {
	o := fixture(t)
	root, e := privateRoot(o.out)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	for _, limit := range []int64{10, 1 << 21} {
		in, e := os.Open(filepath.Join(o.media, "database.dump"))
		if e != nil {
			t.Fatal(e)
		}
		r := entry{name: fmt.Sprint(limit), input: in, size: limit}
		if err := r.copy(t.Context(), root, make([]byte, 2048)); err == nil {
			t.Fatal("accepted changed input")
		}
		if e := in.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
