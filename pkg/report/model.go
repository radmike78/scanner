package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/url"
)

const modelType = "application/vnd.in-toto+json"
const MaxModelBytes int64 = 64 << 30

// ModelMeasurement is a producer receipt. Loading an unsigned snapshot cannot
// re-establish a signature. Verification requires the original envelope, bytes
// and independently configured trust inputs.
type ModelMeasurement struct {
	SPKI     string `json:"signer_spki_sha256"`
	Envelope string `json:"envelope_sha256"`
	Builder  string `json:"builder_id_sha256"`
	Bytes    int64  `json:"bytes"`
}
type ModelTarget struct {
	Asset, Name, Builder string
	Size                 int64
}

type dsseEnvelope struct {
	Type       string `json:"payloadType"`
	Payload    string `json:"payload"`
	Signatures []struct {
		Key       string `json:"keyid,omitempty"`
		Signature string `json:"sig"`
	} `json:"signatures"`
}

var invalidModel = errors.New("model identity, signature, provenance or artifact verification failed")

func modelURI(value string) bool {
	u, err := url.Parse(value)
	return err == nil && label(value) && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
}

func (m *ModelEvidence) verifyStatement(raw, key []byte, target ModelTarget) (*ModelMeasurement, string, error) {
	return m.verifySubjects(raw, key, target, map[string]string{m.Name: m.Digest})
}

// verifySubjects checks an exact, caller-selected subject set. The single-file
// verifier above never admits a bundle by ignoring its other subjects.
func (m *ModelEvidence) verifySubjects(raw, key []byte, target ModelTarget, expected map[string]string) (*ModelMeasurement, string, error) {
	var envelope dsseEnvelope
	if checkComplexity(raw) != nil || json.Unmarshal(raw, &envelope, json.RejectUnknownMembers(true)) != nil || envelope.Type != modelType || len(envelope.Signatures) != 1 {
		return nil, "", invalidModel
	}
	body, err := base64.StdEncoding.Strict().DecodeString(envelope.Payload)
	if err != nil || len(body) == 0 || base64.StdEncoding.EncodeToString(body) != envelope.Payload {
		return nil, "", invalidModel
	}
	signature := envelope.Signatures[0]
	sig, err := base64.StdEncoding.Strict().DecodeString(signature.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != signature.Signature {
		return nil, "", invalidModel
	}
	// DSSE v1 pre-authentication encoding uses octet lengths, not a JSON
	// reserialization. The key identifier never selects the trusted key.
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(modelType), modelType, len(body))
	message := io.MultiReader(bytes.NewBufferString(prefix), bytes.NewReader(body))
	_, fp, err := authenticate(message, bytes.NewReader(sig), bytes.NewReader(key), 1<<20)
	if err != nil || signature.Key != "" && signature.Key != fp {
		return nil, "", invalidModel
	}
	var stmt struct {
		Type          string `json:"_type"`
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		Predicate struct {
			Definition struct {
				Type     string                    `json:"buildType"`
				External map[string]jsontext.Value `json:"externalParameters"`
			} `json:"buildDefinition"`
			Details struct {
				Builder struct {
					ID string `json:"id"`
				} `json:"builder"`
			} `json:"runDetails"`
		} `json:"predicate"`
	}
	if checkComplexity(body) != nil || json.Unmarshal(body, &stmt) != nil || stmt.Type != "https://in-toto.io/Statement/v1" ||
		stmt.PredicateType != "https://slsa.dev/provenance/v1" || len(stmt.Subject) != len(expected) || expected[m.Name] != m.Digest ||
		stmt.Predicate.Details.Builder.ID != target.Builder || !modelURI(stmt.Predicate.Definition.Type) || stmt.Predicate.Definition.External == nil {
		return nil, "", invalidModel
	}
	seen := make(map[string]bool)
	for _, subject := range stmt.Subject {
		digest, known := expected[subject.Name]
		if !known || seen[subject.Name] || len(subject.Digest) != 1 || subject.Digest["sha256"] != digest {
			return nil, "", invalidModel
		}
		seen[subject.Name] = true
	}
	provenance := fmt.Sprintf("%x", sha256.Sum256(body))
	if m.Provenance != "" && m.Provenance != provenance {
		return nil, "", invalidModel
	}
	return &ModelMeasurement{SPKI: fp, Envelope: fmt.Sprintf("%x", sha256.Sum256(raw)), Builder: fmt.Sprintf("%x", sha256.Sum256([]byte(target.Builder))), Bytes: target.Size}, provenance, nil
}

// VerifyModel authenticates the bounded metadata before streaming the inert
// file. No signature field can name a local file, a URL to fetch or a command.
func VerifyModel(base, artifact, envelope, public io.Reader, target ModelTarget) ([]byte, error) {
	if target.Size < 1 || target.Size > MaxModelBytes || !modelURI(target.Builder) {
		return nil, invalidModel
	}
	s, _, err := readSnapshot(base, false)
	if err != nil {
		return nil, err
	}
	if _, err = s.assess(""); err != nil {
		return nil, err
	}
	var model *ModelEvidence
	for _, asset := range s.Assets {
		if asset.ID != target.Asset || asset.Posture == nil || asset.Posture.AI == nil {
			continue
		}
		for i, m := range asset.Posture.AI.Models {
			if m.Name == target.Name {
				model = &asset.Posture.AI.Models[i]
			}
		}
	}
	if model == nil || !validDigest(model.Digest) || model.Measurement != nil || model.Signature != "" && model.Signature != "verified" {
		return nil, invalidModel
	}
	raw, err := boundedRead(envelope, 1<<20)
	if err != nil {
		return nil, invalidModel
	}
	key, err := boundedRead(public, 4096)
	if err != nil {
		return nil, invalidModel
	}
	receipt, pin, err := model.verifyStatement(raw, key, target)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(artifact, target.Size+1))
	if err != nil || n != target.Size || fmt.Sprintf("%x", hash.Sum(nil)) != model.Digest {
		return nil, invalidModel
	}
	model.Signature = "verified"
	model.Provenance = pin
	model.Measurement = receipt
	return encodeEnriched(s)
}
