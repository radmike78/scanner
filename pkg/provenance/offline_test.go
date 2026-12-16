package provenance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"testing"
)

func TestPrivateCosignSubjectAndPolicy(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	hint := sha256.Sum256(der)
	pin := fmt.Sprintf("%x", hint)
	artifact := []byte("bounded artifact")
	hash := sha256.Sum256(artifact)
	bom := fmt.Appendf(nil, `{"bomFormat":"CycloneDX","metadata":{"component":{"type":"file","version":"sha256:%x"}},"version":9007199254740993}`, hash)
	type obj = map[string]any
	sign := func(h [32]byte) []byte {
		sig, e := ecdsa.SignASN1(rand.Reader, k, h[:])
		if e != nil {
			t.Fatal(e)
		}
		return sig
	}
	bundle := func(field string, body obj) []byte {
		b, e := json.Marshal(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": obj{"publicKey": obj{"hint": hint[:]}}, field: body})
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	sig := bundle("messageSignature", obj{"messageDigest": obj{"algorithm": "SHA2_256", "digest": hash[:]}, "signature": sign(hash)})
	attest := func(subject string) []byte {
		payload := fmt.Appendf(nil, `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"pkg","digest":{"sha256":"%s"}}],"predicateType":"https://cyclonedx.org/bom","predicate":%s}`, subject, bom)
		typ := "application/vnd.in-toto+json"
		h := sha256.Sum256(fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(typ), typ, len(payload), payload))
		return bundle("dsseEnvelope", obj{"payload": payload, "payloadType": typ, "signatures": []obj{{"sig": sign(h)}}})
	}
	att := attest(fmt.Sprintf("%x", hash))
	if _, err = VerifyPrivate(artifact, encoded, sig, att, bom, pin); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyPrivate(artifact, encoded, sig, nil, nil, pin); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		subject, signature, attestation, doc []byte
		pin                                  string
	}{
		{[]byte("different"), sig, att, bom, pin}, {artifact, sig, att, bom, ""},
		{artifact, sig[:len(sig)-1], att, bom, pin}, {artifact, sig, attest("wrong"), bom, pin},
		{artifact, sig, att, nil, pin}, {artifact, sig, nil, bom, pin},
		{artifact, sig, att, bytes.Replace(bom, []byte("993"), []byte("992"), 1), pin},
		{artifact, sig, append(att, 'x'), bom, pin},
	} {
		if _, err = VerifyPrivate(bad.subject, encoded, bad.signature, bad.attestation, bad.doc, bad.pin); err == nil {
			t.Fatal("invalid proof accepted")
		}
	}
}
