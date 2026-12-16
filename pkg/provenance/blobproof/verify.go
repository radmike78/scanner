// Package blobproof verifies private Cosign bundles without linking registry clients.
package blobproof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
)

// Private-key bundles are intentionally distinct from public Fulcio/Rekor
// verification. This verifier never obtains a trust anchor from the input.
type privateBundle struct {
	Type     string `json:"mediaType"`
	Material struct {
		Public struct {
			Hint []byte `json:"hint"`
		} `json:"publicKey"`
	} `json:"verificationMaterial"`
	Message *struct {
		Digest struct {
			Algorithm string `json:"algorithm"`
			Value     []byte `json:"digest"`
		} `json:"messageDigest"`
		Signature []byte `json:"signature"`
	} `json:"messageSignature,omitempty"`
	Envelope *struct {
		Payload    []byte `json:"payload"`
		Type       string `json:"payloadType"`
		Signatures []struct {
			Value []byte `json:"sig"`
		} `json:"signatures"`
	} `json:"dsseEnvelope,omitempty"`
}
type PrivateProof struct {
	Artifact  string `json:"artifact_sha256"`
	Key       string `json:"key_spki_sha256"`
	Predicate string `json:"predicate_type,omitempty"`
	SBOM      string `json:"sbom_sha256,omitempty"`
	Policy    string `json:"policy"`
}

var invalidProof = errors.New("private Cosign signature, key pin, subject or SBOM verification failed")

// VerifyPrivate verifies Cosign v0.3 ECDSA P-256 bundles, optionally requiring
// a second DSSE signature over a CycloneDX predicate for the same blob.
func VerifyPrivate(artifact, key, signature, attestation, sbom []byte, pin string) (PrivateProof, error) {
	return verify(artifact, key, signature, attestation, sbom, pin, false)
}

// VerifyImageSBOM checks a DSSE subject against the exact bytes of a single
// platform manifest. The predicate authenticates an inventory, never a release.
func VerifyImageSBOM(manifest, key, attestation, sbom []byte, pin string) (PrivateProof, error) {
	var m struct {
		Schema int `json:"schemaVersion"`
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	if len(manifest) > 65536 || json.Unmarshal(manifest, &m) != nil || m.Schema != 2 || len(m.Config.Digest) != 71 || len(sbom) == 0 || len(attestation) == 0 {
		return PrivateProof{}, invalidProof
	}
	return verify(manifest, key, nil, attestation, sbom, pin, true)
}

func verify(artifact, key, signature, attestation, sbom []byte, pin string, image bool) (PrivateProof, error) {
	fail := PrivateProof{}
	if len(artifact) == 0 || len(key) > 4096 || len(signature) > 4096 || len(attestation) > 4<<20 || len(sbom) > 1<<20 {
		return fail, invalidProof
	}
	block, rest := pem.Decode(key)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), key) {
		return fail, invalidProof
	}
	der := sha256.Sum256(block.Bytes)
	if fmt.Sprintf("%x", der) != pin {
		return fail, invalidProof
	}
	raw, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := raw.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		return fail, invalidProof
	}
	read := func(data []byte, b *privateBundle) bool {
		return json.Unmarshal(data, b, json.RejectUnknownMembers(true)) == nil && b.Type == "application/vnd.dev.sigstore.bundle.v0.3+json" && bytes.Equal(b.Material.Public.Hint, der[:])
	}
	h := sha256.Sum256(artifact)
	var sig privateBundle
	if !image && (!read(signature, &sig) || sig.Envelope != nil || sig.Message == nil || sig.Message.Digest.Algorithm != "SHA2_256" || !bytes.Equal(sig.Message.Digest.Value, h[:]) || !ecdsa.VerifyASN1(pub, h[:], sig.Message.Signature)) {
		return fail, invalidProof
	}
	proof := PrivateProof{Artifact: fmt.Sprintf("%x", h), Key: pin, Policy: "offline pinned P-256 key only, no public log, timestamp or release authorization"}
	if attestation == nil && sbom == nil {
		return proof, nil
	}
	var b privateBundle
	if !read(attestation, &b) || b.Message != nil || b.Envelope == nil {
		return fail, invalidProof
	}
	e := b.Envelope
	if e.Type != "application/vnd.in-toto+json" || len(e.Signatures) != 1 || len(e.Payload) > 2<<20 {
		return fail, invalidProof
	}
	pae := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(e.Type), e.Type, len(e.Payload))
	hash := sha256.Sum256(append(pae, e.Payload...))
	if !ecdsa.VerifyASN1(pub, hash[:], e.Signatures[0].Value) {
		return fail, invalidProof
	}
	var statement struct {
		Type     string `json:"_type"`
		Subjects []struct {
			Name   string `json:"name"`
			Digest struct {
				Hash string `json:"sha256"`
			} `json:"digest"`
		} `json:"subject"`
		PredicateType string         `json:"predicateType"`
		Predicate     jsontext.Value `json:"predicate"`
	}
	if json.Unmarshal(e.Payload, &statement, json.RejectUnknownMembers(true)) != nil || statement.Type != "https://in-toto.io/Statement/v0.1" || len(statement.Subjects) != 1 || statement.Subjects[0].Digest.Hash != proof.Artifact || statement.PredicateType != "https://cyclonedx.org/bom" {
		return fail, invalidProof
	}
	var bom struct {
		Format   string `json:"bomFormat"`
		Metadata struct {
			Root struct {
				Type    string `json:"type"`
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
	}
	provided := jsontext.Value(bytes.Clone(sbom))
	// Cosign reorders JSON object fields. Never coerce numbers via float64.
	if json.Unmarshal(sbom, &bom) != nil || bom.Format != "CycloneDX" || (image && bom.Metadata.Root.Type != "container") || (!image && (bom.Metadata.Root.Type != "file" || bom.Metadata.Root.Version != "sha256:"+proof.Artifact)) || provided.Format(jsontext.ReorderRawObjects(true)) != nil || statement.Predicate.Format(jsontext.ReorderRawObjects(true)) != nil || !bytes.Equal(provided, statement.Predicate) {
		return fail, invalidProof
	}
	proof.Predicate = statement.PredicateType
	proof.SBOM = fmt.Sprintf("%x", sha256.Sum256(sbom))
	return proof, nil
}
