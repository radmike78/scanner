package platform

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoverySet(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	anchor, err := json.Marshal(auditAnchor)
	if err != nil {
		t.Fatal(err)
	}
	r := RecoverySet{put("backup", []byte("PGDMPfixture")), put("audit", auditSample), put("checkpoint", anchor), "blue"}
	ctx := t.Context()
	raw, err := r.Manifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	manifest := put("manifest", raw)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	trusted := put("trusted", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	sig := put("sig", ed25519.Sign(key, raw))
	approved := fmt.Sprintf("%x", sha256.Sum256(raw))
	verify := func(set RecoverySet) error { return set.Verify(ctx, manifest, sig, trusted, approved) }
	if err := verify(r); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if r.Verify(cancelled, manifest, sig, trusted, approved) == nil {
		t.Fatal("cancelled")
	}
	for _, change := range []func(*RecoverySet){
		func(s *RecoverySet) { s.Tenant = "other" },
		func(s *RecoverySet) { s.Dump = put("changed", []byte("PGDMPfixturE")) },
		func(s *RecoverySet) { s.Dump = put("wrong", []byte("not a dump")) },
		func(s *RecoverySet) { s.Audit = put("new", append([]byte("x"), auditSample...)) },
		func(s *RecoverySet) { s.Checkpoint = put("empty", []byte("{}")) },
	} {
		bad := r
		change(&bad)
		if verify(bad) == nil {
			t.Fatal("different recovery set accepted")
		}
	}
	if os.Symlink(r.Dump, filepath.Join(dir, "link")) == nil {
		bad := r
		bad.Dump = filepath.Join(dir, "link")
		if verify(bad) == nil {
			t.Fatal("backup symlink")
		}
	}
	if err := os.Chmod(r.Dump, 0644); err != nil || verify(r) == nil {
		t.Fatal("public backup")
	}
	if err := os.Chmod(r.Dump, 0600); err != nil {
		t.Fatal(err)
	}
	put("sig", make([]byte, 64))
	if verify(r) == nil {
		t.Fatal("signature")
	}
}
