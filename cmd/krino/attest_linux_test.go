package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAttestImages(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	pin := func(data []byte) string { d := fmt.Sprintf("%x", sha256.Sum256(data)); put(d, data); return d }
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := func(name string) (ed25519.PrivateKey, string, string) {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return priv, put(name, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), fmt.Sprintf("%x", sha256.Sum256(der))
	}
	signer, pub, fingerprint := key("producer.pem")
	reviewer, authority, reviewerID := key("reviewer.pem")
	type object = map[string]any
	raw, err := os.ReadFile("../../testdata/results.json")
	var results object
	if err != nil || json.Unmarshal(raw, &results) != nil {
		t.Fatal("fixture unavailable")
	}
	a := results["assets"].([]any)[0].(object)
	now := time.Now().UTC().Truncate(time.Second)
	from, until := now.Add(-time.Hour), now.Add(time.Hour)
	results["captured_at"] = now
	results["assets"] = []any{a}
	runs := a["runs"].([]any)
	var engines []object
	for _, item := range runs {
		r := item.(object)
		e := r["engine"].(string)
		if e == "trivy" {
			r["report"].(object)["Results"].([]any)[0].(object)["Packages"] = []object{{"Name": "demo-lib", "Version": "1.0"}, {"Name": "demo-data", "Version": "2.0"}}
		}
		inventory := append(encode(a["components"]), bytes.Repeat([]byte{' '}, len(engines))...)
		proof := object{"manifest": a["id"], "platform": "linux/amd64", "inventory_sha256": pin(inventory), "package_count": 2, "database_sha256": pin([]byte("inert database " + e)), "configuration_sha256": pin([]byte("settings " + e)), "database_issued_at": from, "database_expires_at": until}
		pin(encode(r["report"]))
		engines = append(engines, object{"engine": e, "version": r["version"], "feed": r["feed"], "lineage": r["lineage"], "image": proof})
	}
	policy := object{"schema": "krino.coverage/v2", "producer_key_sha256": fingerprint, "valid_from": from, "expires_at": until, "max_age_seconds": 3600, "assets": []object{{"id": a["id"], "kind": "container", "application": a["application"], "engines": engines}}}
	approve := func() {
		for name, data := range map[string]object{"results": results, "policy": policy} {
			raw := encode(data)
			put(name+".json", raw)
			if name == "results" {
				raw = fmt.Appendf(nil, "krino.image-review/v1\n%x\n%x\n", sha256.Sum256(encode(policy)), sha256.Sum256(raw))
			}
			put(name+".sig", ed25519.Sign(reviewer, raw))
		}
	}
	out := filepath.Join(dir, "snapshot")
	args := []string{"--input", dir, "--seed", put("seed", signer.Seed()), "--reviewer", authority, "--output", out}
	reject := func() {
		t.Helper()
		if err := attestImages(args); err == nil {
			t.Fatal("accepted bad evidence")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatal("unexpected publication")
		}
	}
	approve()
	put("results.sig", ed25519.Sign(signer, encode(results)))
	reject()
	policy["producer_key_sha256"] = reviewerID
	put("seed", reviewer.Seed())
	approve()
	reject()
	policy["producer_key_sha256"] = fingerprint
	put("seed", signer.Seed())
	policy["expires_at"] = now
	approve()
	reject()
	policy["expires_at"] = until
	proof := engines[1]["image"].(object)
	proof["package_count"] = 1
	approve()
	reject()
	proof["package_count"] = 2
	orig := proof["inventory_sha256"]
	proof["inventory_sha256"] = pin(bytes.Replace(encode(a["components"]), []byte("demo-data"), []byte("other"), 1))
	approve()
	reject()
	proof["inventory_sha256"] = orig
	approve()
	db := proof["database_sha256"].(string)
	put(db, []byte("altered"))
	reject()
	put(db, []byte("inert database trivy"))
	if err := attestImages(args); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = reportCmd(&buf, []string{"--snapshot", out, "--snapshot-signature", out + ".sig", "--snapshot-key", pub, "--coverage-policy", filepath.Join(dir, "policy.json")})
	if err != nil || !strings.Contains(buf.String(), `"all_declared_reported":true`) || !strings.Contains(buf.String(), "DEMO-ONLY-2") {
		t.Fatal("round trip", err)
	}

	opts := []string{"--snapshot", out, "--format", "assistant", "--finding-index", "0"}
	buf.Reset()
	if reportCmd(&buf, opts) == nil || buf.Len() != 0 {
		t.Fatal("unsigned context")
	}
	opts = append(opts, "--snapshot-signature", out+".sig", "--snapshot-key", pub, "--coverage-policy", filepath.Join(dir, "policy.json"))
	if err := reportCmd(&buf, opts); err != nil || !strings.Contains(buf.String(), `"citations":[{`) || !strings.Contains(buf.String(), `"id":"f0-e0"`) || strings.Contains(buf.String(), dir) {
		t.Fatal("bad context", err)
	}
	buf.Reset()
	opts[5] = "9999"
	if reportCmd(&buf, opts) == nil || buf.Len() != 0 {
		t.Fatal("bad index")
	}
}
