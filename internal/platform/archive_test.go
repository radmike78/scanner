package platform

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

var auditSample = []byte("krino.audit/v1 blue\n" + `{"seq":5,"occurred":"2026-12-13T10:20:00Z","actor":"agent","action":"registered","job":null}` + "\n")
var auditAnchor = Anchor{auditSchema, "blue", 1, 5, fmt.Sprintf("%x", sha256.Sum256(auditSample))}

func TestOfflineArchive(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "records")
	if err := os.WriteFile(file, auditSample, 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAudit(file, auditAnchor); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "symlink")
	if os.Symlink(file, link) == nil && VerifyAudit(link, auditAnchor) == nil {
		t.Fatal("followed link")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if VerifyAudit(file, auditAnchor) == nil {
		t.Fatal("world readable")
	}
	for _, edit := range []func(*Anchor){
		func(a *Anchor) { a.Tenant = "green" }, func(a *Anchor) { a.Last++ }, func(a *Anchor) { a.Count++ }, func(a *Anchor) { a.Schema = "bad" }, func(a *Anchor) { a.SHA256 = "wrong" },
	} {
		a := auditAnchor
		edit(&a)
		if checkArchive(bytes.NewReader(auditSample), a) == nil {
			t.Fatal("accepted wrong anchor")
		}
	}
}

func FuzzArchive(f *testing.F) {
	f.Add(auditSample)
	f.Add([]byte("krino.audit/v1 blue\n{}\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 128<<10 {
			return
		}
		if valid := checkArchive(bytes.NewReader(raw), auditAnchor) == nil; valid != bytes.Equal(raw, auditSample) {
			t.Fatal("unexpected verification")
		}
	})
}
