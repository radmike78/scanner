package imageaudit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/registry"
	"github.com/radmike78/scanner/pkg/report"
)

func TestReviewBindsWorkerAndProducer(t *testing.T) {
	for _, link := range []string{"", "registry-link"} {
		t.Run("link="+link, func(t *testing.T) { testBinding(t, link) })
	}
}
func testBinding(t *testing.T, link string) {
	type obj = map[string]any
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	encode := func(x any) []byte { b, e := json.Marshal(x); must(e); return b }
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(time.Hour)
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	input := []byte(`[{"type":"npm","name":"one","version":"1"},{"type":"npm","name":"one","version":"1"}]`)
	inventory := []byte(`[{"id":"a","type":"npm","name":"one","version":"1"},{"id":"b","type":"npm","name":"two","version":"2"}]`)
	raw := []byte("original report")
	config := objectPin([]byte("policy"))
	feed := objectPin([]byte("feed"))
	manifestBytes := encode(obj{"schemaVersion": 2, "config": obj{"digest": "sha256:" + strings.Repeat("a", 64)}})
	manifest := "sha256:" + objectPin(manifestBytes)
	sel := Selection{Image: Image{Digest: manifest, Application: "billing", Platform: "linux/amd64"}, Policy: config, Engines: []string{"krino", "trivy"}, Mode: "concurrent"}
	if link != "" {
		sel.Image.Origin = registry.Origin{Registry: "reg", Authority: "registry.example.org", Repository: "apps/billing"}
	}
	batch := Result{Request: sel, Started: now, Finished: now, Inventory: objectPin(input), Expires: until, Runs: []Run{
		{Engine: "krino", Version: "1", Feed: feed, Status: "partial", Observations: []report.Observation{}, Source: objectPin(raw)},
		{Engine: "trivy", Status: "unavailable"},
	}}
	data, err := batch.Snapshot(sel, now, now)
	must(err)
	p, err := report.ReadPortfolio(bytes.NewReader(data), false, "")
	must(err)
	scope := EvidenceScope{Tenant: "local", Job: "job", Snapshot: p.Digest, Link: link}
	engines := []obj{}
	var run obj
	for i, n := range []string{"krino", "trivy", "grype", "clair"} {
		inv := fmt.Sprintf("%064x", i+1)
		if i == 0 {
			inv = objectPin(inventory)
		}
		x := report.ImageEvidence{Inventory: inv, Packages: 2, Manifest: manifest, Platform: "linux/amd64", Database: feed, Issued: now, Expires: until, Configuration: config}
		engines = append(engines, obj{"engine": n, "version": "1", "feed": feed, "lineage": scope.lineage(), "image": x})
		if i == 0 {
			run = obj{"engine": n, "version": "1", "feed": feed, "lineage": scope.lineage(), "image": x, "source_sha256": objectPin(raw), "status": "complete", "observations": []obj{}}
		}
	}
	policy := encode(obj{"schema": "krino.coverage/v2", "producer_key_sha256": objectPin(der), "valid_from": now, "expires_at": until, "max_age_seconds": 1800, "assets": []obj{{"id": manifest, "kind": "container", "application": "billing", "engines": engines}}})
	foreign := encode(obj{"schema": "krino.snapshot/v1", "captured_at": now, "assets": []obj{{"id": manifest, "kind": "container", "application": "billing", "expected": []string{"krino"}, "runs": []obj{run}}}})
	g := EngineGrant{Schema: "krino.engine-grant/v1", EvidenceScope: EvidenceScope{Tenant: "local", Job: "job", Snapshot: p.Digest, Link: link}, Coverage: objectPin(policy), Signed: objectPin(foreign)}
	objects := map[string][]byte{g.Coverage + ".pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), g.Coverage + ".coverage": policy, g.Signed + ".snapshot": foreign, g.Signed + ".sig": ed25519.Sign(key, foreign), "object-" + objectPin(inventory): inventory}
	if link != "" {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(e)
		der, e := x509.MarshalPKIXPublicKey(&k.PublicKey)
		must(e)
		hint := sha256.Sum256(der)
		bom := obj{"bomFormat": "CycloneDX", "metadata": obj{"component": obj{"type": "container"}}}
		payload := encode(obj{"_type": "https://in-toto.io/Statement/v0.1", "subject": []obj{{"name": "billing", "digest": obj{"sha256": objectPin(manifestBytes)}}}, "predicateType": "https://cyclonedx.org/bom", "predicate": bom})
		typ := "application/vnd.in-toto+json"
		hash := sha256.Sum256(fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(typ), typ, len(payload), payload))
		sig, e := ecdsa.SignASN1(rand.Reader, k, hash[:])
		must(e)
		// A pin covers the exact delivered bytes. Map iteration order can
		// differ between the separate signed predicate and this file.
		sbom := encode(bom)
		g.Publisher, g.SBOM = objectPin(der), objectPin(sbom)
		objects[g.Publisher+".pem"] = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		objects[g.SBOM+".dsse"] = encode(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": obj{"publicKey": obj{"hint": hint[:]}}, "dsseEnvelope": obj{"payload": payload, "payloadType": typ, "signatures": []obj{{"sig": sig}}}})
		objects[g.SBOM+".cdx"] = sbom
		objects[objectPin(manifestBytes)+".manifest"] = manifestBytes
	}
	originals := map[string][]byte{objectPin(input): input, objectPin(raw): raw}

	read := func(name string, max int64) ([]byte, error) { return objects[name], nil }
	check := func(ctx context.Context, when time.Time) (*EngineReceipt, error) {
		return BindInventories(ctx, scope, p, encode(g), originals, read, when)
	}
	got, err := check(t.Context(), now)
	must(err)
	if (got.Publisher != nil) != (link != "") || got.Authentication.Gaps != 3 || len(got.Engines) != 2 || got.Engines[0].Common != 1 || got.Engines[0].Status != "partial" || got.Engines[1].Signed != "missing" || got.Engines[1].Status != "unavailable" || !got.Until.Equal(now.Add(30*time.Minute)) {
		t.Fatal(got.Engines)
	}
	bad := func() {
		t.Helper()
		if _, e := check(t.Context(), now); e == nil {
			t.Fatal("accepted invalid scope")
		}
	}
	for _, group := range []map[string][]byte{objects, originals} {
		for k, b := range group {
			group[k] = []byte("changed")
			bad()
			group[k] = b
		}
	}
	row := &p.Coverage[0]
	for _, v := range []*string{&row.Version, &row.Asset, &row.App, &row.SourceHash, &row.Feed, &row.Lineage, &row.Status, &g.Job, &g.Tenant, &g.Link, &g.Snapshot, &g.Schema, &g.Publisher, &g.SBOM} {
		saved := *v
		*v = objectPin(nil)
		bad()
		*v = saved
	}
	if _, err := check(t.Context(), until); err == nil {
		t.Fatal("expired")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := check(ctx, now); err == nil {
		t.Fatal("cancelled")
	}
}
