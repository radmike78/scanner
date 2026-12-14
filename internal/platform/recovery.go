package platform

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/radmike78/scanner/internal/fileguard"
)

// RecoverySet is supplied by the operator, never read from signed data.
// A database dump can contain several tenants. The anchor covers only the
// selected tenant's audit archive. The dump digest covers the entire file.
type RecoverySet struct {
	Dump, Audit, Checkpoint, Tenant string
}
type recoveryManifest struct {
	Schema string `json:"schema"`
	Digest string `json:"pg_dump_sha256"`
	Size   int64  `json:"pg_dump_bytes"`
	Audit  Anchor `json:"audit"`
}

func measureDump(ctx context.Context, path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() <= 5 {
		return "", 0, invalid
	}
	f, err := fileguard.Open(path, info.Size(), true)
	if err != nil {
		return "", 0, invalid
	}
	defer f.Close()
	unchanged := func() bool {
		now, err := f.Stat()
		return err == nil && os.SameFile(info, now) && now.Mode().Perm()&0077 == 0 && info.Size() == now.Size() && info.ModTime().Equal(now.ModTime())
	}
	if !unchanged() {
		return "", 0, invalid
	}
	var header [5]byte
	if _, err := io.ReadFull(f, header[:]); err != nil || string(header[:]) != "PGDMP" {
		return "", 0, invalid
	}
	h := sha256.New()
	h.Write(header[:])
	buf := make([]byte, 128<<10)
	for left := info.Size() - 5; left > 0; {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		n, err := io.ReadFull(f, buf[:min(left, int64(len(buf)))])
		if err != nil {
			return "", 0, invalid
		}
		h.Write(buf[:n])
		left -= int64(n)
	}
	if !unchanged() || ctx.Err() != nil {
		return "", 0, invalid
	}
	return fmt.Sprintf("%x", h.Sum(nil)), info.Size(), nil
}

func (r RecoverySet) Manifest(ctx context.Context) ([]byte, error) {
	anchor, err := ReadAnchor(r.Checkpoint)
	if err != nil || anchor.Tenant != r.Tenant || ctx.Err() != nil || VerifyAudit(r.Audit, anchor) != nil {
		return nil, invalid
	}
	digest, size, err := measureDump(ctx, r.Dump)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(recoveryManifest{"krino.recovery/v1", digest, size, anchor})
	if err != nil {
		return nil, invalid
	}
	return append(data, '\n'), nil
}

// Verify checks the independently approved revision and signature before
// reading a potentially large backup. No backup content is executed.
func (r RecoverySet) Verify(ctx context.Context, manifest, signature, key, approved string) error {
	data, err := Private(manifest, 4096)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != approved {
		return invalid
	}
	sig, err := Private(signature, ed25519.SignatureSize)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return invalid
	}
	trust, err := Private(key, 4096)
	if err != nil {
		return invalid
	}
	block, rest := pem.Decode(trust)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), trust) {
		return invalid
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok || !ed25519.Verify(pub, data, sig) {
		return invalid
	}
	expected, err := r.Manifest(ctx)
	if err != nil || !bytes.Equal(data, expected) {
		return corrupt
	}
	return nil
}
