package main

import (
	"crypto/ed25519"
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

func TestReportGateUsesFullPolicy(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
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
	key := write("producer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	now := time.Now().UTC()
	policy := fmt.Sprintf(`{"schema":"krino.coverage/v1","producer_key_sha256":"%x","valid_from":%q,"expires_at":%q,"max_age_seconds":3600,"assets":[
	{"id":"one","kind":"host","application":"A","engines":[{"engine":"inventory","version":"v1","feed":"demo"}]},
	{"id":"two","kind":"host","application":"B","engines":[{"engine":"inventory","version":"v1","feed":"demo"}]}]}`, sha256.Sum256(der), now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	const asset = `{"id":"one","kind":"host","application":"A","expected":["inventory"],"runs":[{"engine":"inventory","version":"v1","feed":"demo","status":"complete","observations":[]}]}`
	second := strings.NewReplacer(`"one"`, `"two"`, `"A"`, `"B"`).Replace(asset)
	signed := func(name, assets string, at time.Time) (string, string) {
		data := []byte(fmt.Sprintf(`{"schema":"krino.snapshot/v1","captured_at":%q,"assets":[%s]}`, at.Format(time.RFC3339), assets))
		return write(name, data), write(name+".sig", ed25519.Sign(priv, data))
	}
	path, sig := signed("input", asset, now)
	base := []string{"--snapshot", path, "--application", "A"}
	args := append(base, "--coverage-policy", write("policy", []byte(policy)), "--snapshot-key", key, "--snapshot-signature", sig)
	var out strings.Builder
	if err := reportCmd(&out, args); err == nil || !strings.Contains(err.Error(), "full policy") || !strings.Contains(out.String(), `"policy_incomplete_runs":1`) || strings.Contains(out.String(), `"two"`) {
		t.Fatal("filter concealed a gap or revealed another asset", err)
	}
	reject := func(args []string) {
		t.Helper()
		out.Reset()
		if err := reportCmd(&out, args); err == nil || out.Len() != 0 {
			t.Fatal("invalid authentication produced output")
		}
	}
	reject(append(base, "--coverage-policy="))
	reject(append(base, "--snapshot-key", key))
	reject(append(args, "--previous", path))
	reject(append(args, "--previous-signature", sig))
	reject(append(args, "--snapshot-signature", key))
	old, olderSig := signed("earlier", asset+","+second, now.Add(-time.Minute))
	signed("input", asset+","+second, now)
	out.Reset()
	if err := reportCmd(&out, append(args, "--previous", old, "--previous-signature", olderSig)); err != nil || !strings.Contains(out.String(), "previous_authentication") {
		t.Fatal(err)
	}
	reject(append(args, "--previous", old, "--previous-signature", sig))
}
