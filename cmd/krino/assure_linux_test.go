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

// Exercise the real assessor CLI and producer with separate, transient
// authorities. All four report bodies are synthetic regression inputs.
func TestIndependentImageChange(t *testing.T) {
	type obj = map[string]any
	dir := func() string {
		d := t.TempDir()
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	write := func(d, n string, b []byte) string {
		p := filepath.Join(d, n)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	hash := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	auth := dir()
	key := func(n string) (ed25519.PrivateKey, string) {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		write(auth, n+".pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		return priv, hash(der)
	}
	producer, producerID := key("producer")
	reviewer, _ := key("reviewer")
	assessor, assessorID := key("assessor")
	seed := write(dir(), "producer.seed", producer.Seed())
	write(auth, "assessor.seed", assessor.Seed())
	now := time.Now().UTC().Truncate(time.Second)
	from, until := now.Add(-time.Hour), now.Add(time.Hour)
	trial := func(phase string) string {
		d := dir()
		pin := func(b []byte) string { id := hash(b); write(d, id, b); return id }
		manifest := "sha256:" + strings.Repeat("b", 64)
		ver := "1.1"
		at := now
		if phase == "baseline" {
			manifest = "sha256:" + strings.Repeat("a", 64)
			ver = "1.0"
			at = at.Add(-time.Minute)
		}
		var data obj
		if err := json.Unmarshal(bytes.ReplaceAll(read("../../testdata/results.json"), []byte("sha256:"+strings.Repeat("a", 64)), []byte(manifest)), &data); err != nil {
			t.Fatal(err)
		}
		a := data["assets"].([]any)[0].(obj)
		data["assets"] = []obj{a}
		data["captured_at"] = at
		items := a["components"].([]any)
		items[0].(obj)["version"] = ver
		var engines []obj
		for _, entry := range a["runs"].([]any) {
			r := entry.(obj)
			e := r["engine"].(string)
			doc := r["report"].(obj)
			switch e {
			case "trivy":
				v := doc["Results"].([]any)[0].(obj)
				v["Packages"] = []obj{{"Name": "demo-lib", "Version": ver}, {"Name": "demo-data", "Version": "2.0"}}
				v["Vulnerabilities"] = []obj{}
			case "krino":
				obs := []obj{}
				if phase == "baseline" || phase == "introduced" {
					id := "DEMO-CHANGE"
					if phase == "introduced" {
						id = "DEMO-REGRESSION"
					}
					obs = append(obs, obj{"component": "os/demo-lib", "installed": ver, "advisory": id, "disposition": "affected", "severity": "high"})
				}
				doc["observations"] = obs
			case "grype":
				doc["matches"] = []obj{}
			case "clair":
				doc["packages"].(obj)["7"].(obj)["version"] = ver
				doc["vulnerabilities"] = obj{}
				doc["package_vulnerabilities"] = obj{}
			}
			pin(encode(doc))
			db := "isolated regression " + e
			if phase == "feed" && e == "grype" {
				db += " mismatch"
			}
			inv := encode(items)
			if phase == "drift" && e == "grype" {
				inv = bytes.ReplaceAll(inv, []byte("demo-data"), []byte("changed"))
			}
			engines = append(engines, obj{"engine": e, "version": r["version"], "feed": r["feed"], "lineage": r["lineage"],
				"image": obj{"manifest": manifest, "platform": "linux/amd64", "inventory_sha256": pin(inv), "package_count": 2, "database_sha256": pin([]byte(db)), "configuration_sha256": pin([]byte("config " + e)), "database_issued_at": from.Format("2006-01-02T15:04:05-07:00"), "database_expires_at": until.Format("2006-01-02T15:04:05-07:00")}})
		}
		policy := encode(obj{"schema": "krino.coverage/v2", "producer_key_sha256": producerID, "valid_from": from, "expires_at": until, "max_age_seconds": 3600, "assets": []obj{{"id": manifest, "kind": "container", "application": a["application"], "engines": engines}}})
		raw := encode(data)
		write(d, "results.json", raw)
		write(d, "policy.json", policy)
		write(d, "policy.sig", ed25519.Sign(reviewer, policy))
		write(d, "results.sig", ed25519.Sign(reviewer, fmt.Appendf(nil, "krino.image-review/v1\n%s\n%s\n", hash(policy), hash(raw))))
		if err := attestImages([]string{"--input", d, "--seed", seed, "--reviewer", filepath.Join(auth, "reviewer.pem"), "--output", filepath.Join(d, "snapshot")}); err != nil {
			t.Fatal(phase, err)
		}
		return d
	}
	before := trial("baseline")
	order := obj{"schema": "krino.image-change/v1", "tenant": "local", "before_sha256": hash(read(filepath.Join(before, "snapshot"))), "assessor_key_sha256": assessorID, "package": "demo-lib", "ecosystem": "deb", "installed": "1.0", "candidate": "1.1", "advisory": "DEMO-CHANGE", "expires_at": until}
	check := func(after, want string) {
		t.Helper()
		order["after_sha256"] = hash(read(filepath.Join(after, "snapshot")))
		b := encode(order)
		write(auth, "change.json", b)
		write(auth, "change.sig", ed25519.Sign(reviewer, b))
		out := filepath.Join(dir(), "result")
		args := []string{"--before", before, "--after", after, "--authority", auth, "--output", out}
		err := assureImages(args)
		if want == "invalid" {
			if _, e := os.Stat(out); err == nil || !os.IsNotExist(e) {
				t.Fatal("invalid evidence escaped")
			}
			return
		}
		if (err != nil) != (want != "pass") {
			t.Fatal(want, err)
		}
		outData := read(out)
		var got obj
		if json.Unmarshal(outData, &got) != nil || !ed25519.Verify(assessor.Public().(ed25519.PublicKey), outData, read(out+".sig")) || got["production_authorized"] != false || got["closure_verified"] != false || got["comparison_blocked"] != (want != "pass") || len(got["engines"].([]any)) != 4 {
			t.Fatal("bad verdict")
		}
		if want == "introduced" && !bytes.Contains(outData, []byte("DEMO-REGRESSION")) {
			t.Fatal("new finding hidden")
		}
		if assureImages(args) == nil {
			t.Fatal("overwrote receipt")
		}
	}
	good := trial("candidate")
	check(good, "pass")
	check(trial("introduced"), "introduced")
	check(trial("drift"), "held")
	check(trial("feed"), "invalid")
	order["expires_at"] = now
	check(good, "invalid")
	order["expires_at"] = until
	write(auth, "assessor.seed", producer.Seed())
	order["assessor_key_sha256"] = producerID
	check(good, "invalid")
	write(auth, "assessor.seed", assessor.Seed())
	order["assessor_key_sha256"] = assessorID
	write(good, "snapshot.sig", ed25519.Sign(reviewer, read(filepath.Join(good, "snapshot"))))
	check(good, "invalid")
}
