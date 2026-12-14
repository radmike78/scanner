package main

import (
	"github.com/radmike78/scanner/internal/platform"
	"os"
	"path/filepath"
	"testing"
)

func TestStage(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	valid := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	valid(os.Mkdir(filepath.Join(src, "..v1"), 0700))
	valid(os.Symlink("..v1", filepath.Join(src, "..data")))
	for _, key := range []string{"db.json", "password", "ca.pem", "console.json", "server.crt", "client-ca.pem", "server.key", "producer.pem", "policy.json"} {
		valid(os.WriteFile(filepath.Join(src, "..v1", key), []byte(key), 0444))
		valid(os.Symlink("..data/"+key, filepath.Join(src, key)))
	}
	for range 2 {
		valid(stageCredentials(src, dst, "worker"))
	}
	if _, err := os.Stat(filepath.Join(dst, "server.key")); !os.IsNotExist(err) {
		t.Fatal("unexpected key")
	}
	valid(stageCredentials(src, dst, "console"))
	data, err := platform.Private(filepath.Join(dst, "server.key"), 64)
	valid(err)
	if string(data) != "server.key" {
		t.Fatal("wrong data")
	}
	if _, err := os.Stat(filepath.Join(dst, "producer.pem")); !os.IsNotExist(err) {
		t.Fatal("unexpected producer key")
	}
	valid(stageCredentials(src, dst, "current"))
	for _, key := range []string{"producer.pem", "policy.json"} {
		b, e := platform.Private(filepath.Join(dst, key), 128)
		valid(e)
		if string(b) != key {
			t.Fatal("bad trust projection")
		}
	}
	valid(os.WriteFile(filepath.Join(src, "client.crl"), []byte("prior"), 0444))
	valid(stageCredentials(src, dst, "console"))
	valid(os.Remove(filepath.Join(src, "client.crl")))
	valid(stageCredentials(src, dst, "console"))
	for _, key := range []string{"client.crl", "policy.json", "producer.pem"} {
		if _, err := os.Lstat(filepath.Join(dst, key)); !os.IsNotExist(err) {
			t.Fatal("old material retained", key)
		}
	}
	valid(stageCredentials(src, dst, "worker"))
	if _, err := os.Lstat(filepath.Join(dst, "server.key")); !os.IsNotExist(err) {
		t.Fatal("console key left on worker")
	}
	valid(os.Remove(filepath.Join(src, "password")))
	valid(os.Symlink(filepath.Join(dst, "server.key"), filepath.Join(src, "password")))
	if stageCredentials(src, dst, "worker") == nil || stageCredentials(src, dst, "manager") == nil {
		t.Fatal("escaped projection or unexpected role")
	}
}
