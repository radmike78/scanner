package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
)

type unexpectedArtifact struct{ t *testing.T }

func (a unexpectedArtifact) Read([]byte) (int, error) {
	a.t.Fatal("read before authenticating scope")
	return 0, nil
}

func TestModelTrustBoundaries(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(der))
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("inert")))
	base := strings.Replace(baseInventory, `"id":"d"`, `"id":"d","posture":{"ai":{"models":[{"name":"m","format":"safetensors","sha256":"`+digest+`"}]}}`, 1)
	builder := "https://builder.invalid/offline"
	target := ModelTarget{"d", "m", builder, 5}
	body := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[{"name":"m","digest":{"sha256":"%s"}}],"predicate":{"buildDefinition":{"buildType":"https://example.invalid/training","externalParameters":{}},"runDetails":{"builder":{"id":"%s"}}}}`, digest, builder)
	sign := func(data string) string {
		message := fmt.Sprintf("DSSEv1 %d %s %d %s", len(modelType), modelType, len(data), data)
		sig := ed25519.Sign(private, []byte(message))
		return fmt.Sprintf(`{"payloadType":"%s","payload":"%s","signatures":[{"keyid":"%s","sig":"%s"}]}`, modelType, base64.StdEncoding.EncodeToString([]byte(data)), fingerprint, base64.StdEncoding.EncodeToString(sig))
	}
	valid := sign(body)
	publisher := trialPublisher{Name: "m", Public: string(key), Builder: builder, Statement: contextHash([]byte(body))}
	receipt, e := publisher.verify(digest, strings.Repeat("c", 64), []byte(valid))
	if e != nil || receipt.Signer != fingerprint || receipt.Statement != publisher.Statement {
		t.Fatal(e, receipt)
	}
	if _, e := publisher.verify(digest, fingerprint, []byte(valid)); e == nil {
		t.Fatal("publisher cannot be trial observer")
	}
	if _, e := publisher.verify(strings.Repeat("d", 64), strings.Repeat("c", 64), []byte(valid)); e == nil {
		t.Fatal("wrong trial model")
	}
	reject := func(snapshot, doc string, spec ModelTarget) {
		t.Helper()
		if data, err := VerifyModel(strings.NewReader(snapshot), unexpectedArtifact{t}, strings.NewReader(doc), bytes.NewReader(key), spec); err == nil || data != nil {
			t.Fatal("invalid receipt")
		}
	}
	for _, bad := range []string{
		strings.Replace(valid, fingerprint, strings.Repeat("c", 64), 1),
		strings.Replace(valid, modelType, "text/plain", 1),
		strings.Replace(valid, `"payload":`, `"payload":"x","payload":`, 1),
		sign(strings.Replace(body, `"externalParameters":{}`, `"externalParameters":null`, 1)),
		sign(strings.Replace(body, `"name":"m"`, `"name":"m","name":"m"`, 1)),
		sign(strings.Replace(body, builder, "http://builder.invalid", 1)),
		sign(strings.Replace(body, "provenance/v1", "provenance/v0.2", 1)),
	} {
		reject(base, bad, target)
	}
	reject(strings.Replace(base, `"format":"safetensors"`, `"format":"safetensors","signature":"invalid"`, 1), valid, target)
	reject(strings.Replace(base, `"format":"safetensors"`, `"format":"safetensors","provenance_sha256":"`+digest+`"`, 1), valid, target)
	oversized := target
	oversized.Size = MaxModelBytes + 1
	reject(base, valid, oversized)
	for _, artifact := range []string{"iner", "inert!", "inert"} {
		data, err := VerifyModel(strings.NewReader(base), strings.NewReader(artifact), strings.NewReader(valid), bytes.NewReader(key), target)
		if artifact != "inert" {
			if err == nil || data != nil {
				t.Fatal("size mismatch")
			}
			continue
		}
		if err != nil || !bytes.Contains(data, []byte(fingerprint)) {
			t.Fatal("missing signer", err)
		}
		if p := readSample(t, data, ""); p.Totals.Gaps != 4 || p.Totals.Instances != 0 {
			t.Fatal("coverage changed")
		}
	}
}

// Exercise both the outer untrusted DSSE transport and signed but malformed
// statements. The key is ephemeral and no artifact is opened by this harness.
func FuzzModelProvenance(f *testing.F) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		f.Fatal(err)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	f.Add([]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"sig":"AA=="}]}`), false)
	f.Add([]byte(`{"predicate":{"runDetails":{}},"subject":[]}`), true)
	f.Add([]byte("{}"), true)
	f.Add([]byte("{}"), false)
	f.Fuzz(func(t *testing.T, input []byte, signed bool) {
		if len(input) > 64<<10 {
			return
		}
		data := input
		if signed {
			pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(modelType), modelType, len(input), input)
			sig := ed25519.Sign(key, []byte(pae))
			data = []byte(fmt.Sprintf(`{"payloadType":"%s","payload":"%s","signatures":[{"sig":"%s"}]}`, modelType, base64.StdEncoding.EncodeToString(input), base64.StdEncoding.EncodeToString(sig)))
		}
		m := ModelEvidence{Name: "fixture", Digest: strings.Repeat("b", 64)}
		v, pin, err := m.verifyStatement(data, trust, ModelTarget{Name: "fixture", Builder: "https://example.invalid/training", Size: 32})
		if err != nil {
			if v != nil || pin != "" {
				t.Fatal("failed signature produced evidence")
			}
			return
		}
		if !signed || v == nil || pin != fmt.Sprintf("%x", sha256.Sum256(input)) || v.Envelope != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatal("invalid claim")
		}
	})
}
