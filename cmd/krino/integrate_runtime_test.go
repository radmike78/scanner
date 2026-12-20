package main

import (
	"bytes"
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
	"time"

	"github.com/radmike78/scanner/internal/privatefile"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/report"
)

func TestRuntimeExportOperatorCheck(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "projection.json")
	save := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	policy, err := json.Marshal(report.PodPolicy{Schema: "krino.pod-policy/v1", Producer: fmt.Sprintf("%x", sha256.Sum256(der)), Cluster: "east", Namespace: "payments", UID: "scan", Generation: 1, App: "billing", From: now.Add(-time.Hour), Expires: now.Add(time.Hour), MaxAge: 3600})
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("c", 64)
	raw := `{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"namespace":"payments","uid":"pod-1","name":"billing"},"spec":{"containers":[{"name":"app","image":"registry.example/team/api:latest","args":["hidden-credential-sample"]}]},"status":{"phase":"Running","containerStatuses":[{"name":"app","imageID":"registry.example/team/api@sha256:` + digest + `","state":{"running":{}}}]}}]}`
	snapshot, err := report.PodSnapshot(policy, now, []report.PodRecord{{UID: "pod-1", Containers: 1, Images: []string{digest}}})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, snapshot)
	opts := []string{"export-runtime", "--cluster", "east", "--namespace", "payments", "--input", save("pods", []byte(raw)), "--output", target}
	checks := []string{"--policy", save("policy", policy), "--operator-key", save("key", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "--snapshot", save("snapshot", snapshot), "--signature", save("sig", sig)}
	reject := func(opts []string) {
		t.Helper()
		if err := integrateCmd(opts); err == nil || strings.Contains(err.Error(), "hidden-credential-sample") {
			t.Fatal("accepted invalid input or disclosed private content")
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatal("published failed export")
		}
	}
	reject(append(opts, checks[:6]...))
	reject(append(opts, "--snapshot="))
	reject(append(append(opts, checks...), "--cluster", "west"))
	reject(append(append(opts, checks...), "--namespace", "private"))
	reject(append(append(opts, checks...), "--signature", save("bad", bytes.Repeat([]byte{1}, 64))))
	for _, change := range [][2]string{{"pod-1", "pod-2"}, {digest, strings.Repeat("b", 64)}, {"Running", "Pending"}} {
		save("pods", []byte(strings.Replace(raw, change[0], change[1], 1)))
		reject(append(opts, checks...))
	}
	save("pods", []byte(raw))
	if err := integrateCmd(append(opts, checks...)); err != nil {
		t.Fatal(err)
	}
	data, err := privatefile.Read(target, 1<<20)
	if err != nil || bytes.Contains(data, []byte("hidden-credential-sample")) {
		t.Fatal(err)
	}
	inv, err := kube.ReviewInventory("east", data)
	if err != nil || inv.Rows[0].Digest != "sha256:"+digest {
		t.Fatal(inv, err)
	}
	scope := runtimeScope{Policy: checks[1], Key: checks[3], Snapshot: checks[5], Signature: checks[7]}
	if _, err := scope.compare(inv, "payments", now.Add(time.Hour)); err == nil {
		t.Fatal("accepted expired policy")
	}
	if err := integrateCmd(opts); err == nil {
		t.Fatal("overwrote existing output")
	}
	if err := integrateCmd(append(opts, "--output", filepath.Join(dir, "unsigned.json"))); err != nil {
		t.Fatal(err)
	}
}
