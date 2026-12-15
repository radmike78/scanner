package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestImageOriginalsCLI(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := store("producer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	stamp := time.Now().UTC()
	now, from, until := stamp.Format(time.RFC3339), stamp.Add(-time.Hour).Format(time.RFC3339), stamp.Add(time.Hour).Format(time.RFC3339)
	manifest := "sha256:" + strings.Repeat("b", 64)
	var engines, runs []string
	var last string
	for _, engine := range []string{"trivy", "grype", "krino", "clair"} {
		data := bytes.Repeat([]byte(engine+" private original observation "), 70000)
		report := fmt.Sprintf("%x", sha256.Sum256(data))
		inv := []byte("private inventory " + engine)
		inventory := fmt.Sprintf("%x", sha256.Sum256(inv))
		store(report, data)
		last = store(inventory, inv)
		id := fmt.Sprintf(`"engine":%q,"feed":"fixture","lineage":"test","version":"v1","image":{"manifest":%q,"platform":"linux/amd64","inventory_sha256":%q,"package_count":1,"configuration_sha256":%q,"database_sha256":%q,"database_issued_at":%q,"database_expires_at":%q}`, engine, manifest, inventory, strings.Repeat("c", 64), strings.Repeat("d", 64), from, until)
		engines = append(engines, "{"+id+"}")
		runs = append(runs, fmt.Sprintf(`{%s,"status":"complete","source_sha256":%q,"observations":[]}`, id, report))
	}
	policy := fmt.Sprintf(`{"schema":"krino.coverage/v2","producer_key_sha256":"%x","valid_from":%q,"expires_at":%q,"max_age_seconds":3600,"assets":[{"id":%q,"kind":"container","application":"demo","engines":[%s]}]}`, sha256.Sum256(der), from, until, manifest, strings.Join(engines, ","))
	snapshot := []byte(fmt.Sprintf(`{"schema":"krino.snapshot/v1","captured_at":%q,"assets":[{"id":%q,"kind":"container","application":"demo","expected":["krino","trivy","grype","clair"],"runs":[%s]}]}`, now, manifest, strings.Join(runs, ",")))
	master := make([]byte, 32)
	rand.Read(master)
	dest := filepath.Join(dir, "sealed")
	args := []string{"--snapshot", store("input", snapshot), "--snapshot-key", key, "--snapshot-signature", store("sig", ed25519.Sign(priv, snapshot)), "--coverage-policy", store("policy", []byte(policy)), "--evidence-tenant", "alpha", "--evidence-key", store("secret", master), "--evidence-archive", dest}
	run := func(ok bool, extra ...string) {
		t.Helper()
		var out bytes.Buffer
		err := reportCmd(&out, append(args, extra...))
		if ok && (err != nil || !strings.Contains(out.String(), `"originals_verified":true`) || strings.Contains(out.String(), "private original")) || !ok && (err == nil || out.Len() != 0) {
			t.Fatalf("expected success=%t, got %v with %d output bytes", ok, err, out.Len())
		}
	}
	run(false)
	run(false, "--retain-from=")
	run(false, "--retain-from", dir, "--snapshot-signature", key)
	run(true, "--retain-from", dir)
	run(false, "--retain-from", dir)
	data, err := os.ReadFile(dest)
	if err != nil || bytes.Contains(data, []byte("private original")) || bytes.Contains(data, []byte("private inventory")) {
		t.Fatal("missing or plaintext archive", err)
	}
	run(true, "--retain-from", dir, "--evidence-archive", dest+"2")
	second, err := os.ReadFile(dest + "2")
	if err != nil || bytes.Equal(data, second) {
		t.Fatal("capture reused ciphertext", err)
	}
	run(false, "--evidence-tenant", "beta")
	rand.Read(master)
	run(false, "--evidence-key", store("other", master))
	run(false, "--coverage-policy", store("newpolicy", []byte(policy+" ")))
	run(false, "--snapshot", store("newinput", append(snapshot, ' ')), "--snapshot-signature", store("newsig", ed25519.Sign(priv, append(snapshot, ' '))))
	if err := os.Chmod(last, 0644); err != nil {
		t.Fatal(err)
	}
	run(false, "--retain-from", dir, "--evidence-archive", dest+"3")
	if err := os.Chmod(last, 0600); err != nil {
		t.Fatal(err)
	}
	store(filepath.Base(last), []byte("replaced"))
	run(false, "--retain-from", dir, "--evidence-archive", dest+"3")
	if _, err := os.Stat(dest + "3"); !os.IsNotExist(err) {
		t.Fatal("bad original published")
	}
	if err := os.Remove(last); err != nil {
		t.Fatal(err)
	}
	run(true)
	run(false, "--restore-original", last, "--application", "demo")
	run(false, "--restore-original", filepath.Join(dir, strings.Repeat("a", 64)))
	run(true, "--restore-original", last)
	recovered, err := os.ReadFile(last)
	if err != nil || string(recovered) != "private inventory clair" {
		t.Fatal("failed original recovery", err)
	}
	run(false, "--restore-original", last)
	if err = os.Remove(last); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(data)
	bad[len(bad)/2] ^= 1
	for _, modified := range [][]byte{bad, data[:len(data)-1], append(data, 1)} {
		store("sealed", modified)
		run(false, "--restore-original", last)
		if _, err := os.Stat(last); !os.IsNotExist(err) {
			t.Fatal("restored from damaged archive")
		}
	}
}
