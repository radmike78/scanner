package modelfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/openssf-key.sig was written by the OpenSSF model_signing tool
// (version 1.1.1, `model_signing sign key`) over a directory holding
// model.safetensors ("weights-of-a-demo-model") and config.json.
func TestASignatureWrittenByTheOpenSSFToolIsRead(t *testing.T) {
	data, err := os.ReadFile("testdata/openssf-key.sig")
	if err != nil {
		t.Fatal(err)
	}
	s, ok := ReadSignature("opt/models/signed/model.sig", data)
	if !ok {
		t.Fatal("the signature was not recognised")
	}
	if s.Model != "signed" || s.Method != "files" || !s.WithKey || s.SignedBy != "" || len(s.Resources) != 2 {
		t.Fatalf("signature = %+v", s)
	}
	// sha256 of "weights-of-a-demo-model".
	const weights = "3f74622b0e540317f1ce4363b46dc18f77e15eeb3d14c8c89be83a16a6d516ba"
	if r := s.Resources[1]; r.Name != "model.safetensors" || r.Algorithm != "sha256" || r.Digest != weights {
		t.Errorf("resource = %+v", r)
	}

	model := File{Path: "opt/models/signed/model.safetensors", SHA256: weights}
	if c := Cover([]Signature{s}, []File{model}); c[model.Path] != (Coverage{Signature: s.Path, State: Matches}) {
		t.Errorf("an unchanged file: %+v", c)
	}
	model.SHA256 = strings.Repeat("0", 64)
	if c := Cover([]Signature{s}, []File{model}); c[model.Path].State != Differs {
		t.Errorf("a changed file: %+v", c)
	}
	// The same signature kept one directory up, beside the model's folder.
	above := s
	above.Path = "opt/models/model.sig"
	model.SHA256 = weights
	if c := Cover([]Signature{above}, []File{model}); c[model.Path].State != Matches {
		t.Errorf("a signature in the parent directory: %+v", c)
	}
	// A file the signature does not list, and one with no digest taken.
	other := File{Path: "opt/models/other.gguf", SHA256: weights}
	unread := File{Path: "opt/models/signed/model.safetensors"}
	c := Cover([]Signature{s}, []File{other, unread})
	if _, listed := c[other.Path]; listed || c[unread.Path].State != NotCompared {
		t.Errorf("coverage = %+v", c)
	}
	// Hashed in pieces: the digests are not of whole files.
	shards := s
	shards.Method = "shards"
	if c := Cover([]Signature{shards}, []File{model}); c[model.Path].State != NotCompared {
		t.Errorf("a sharded signature was compared: %+v", c)
	}
	// One signature that matches is enough when two list the file.
	stale := s
	stale.Path = "opt/models/signed/old.sig"
	stale.Resources = []Resource{{Name: "model.safetensors", Algorithm: "sha256", Digest: strings.Repeat("f", 64)}}
	for _, order := range [][]Signature{{s, stale}, {stale, s}} {
		if c := Cover(order, []File{model}); c[model.Path].State != Matches {
			t.Errorf("with a stale second signature: %+v", c)
		}
	}
}

func bundleFor(t *testing.T, material map[string]any, st map[string]any) []byte {
	t.Helper()
	payload, _ := json.Marshal(st)
	b, err := json.Marshal(map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": material,
		"dsseEnvelope":         map[string]any{"payloadType": "application/vnd.in-toto+json", "payload": base64.StdEncoding.EncodeToString(payload)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func statementOf(resources ...map[string]string) map[string]any {
	return map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://model_signing/signature/v1.0",
		"subject":   []map[string]any{{"name": "m"}},
		"predicate": map[string]any{"resources": resources, "serialization": map[string]any{"method": "files"}}}
}

// A signature made through Sigstore carries a certificate naming who asked
// for it. Krino reports that as a claim.
func TestTheSignerASignatureNamesIsReportedAsAClaim(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := asn1.Marshal("https://token.actions.githubusercontent.com")
	who, _ := url.Parse("https://github.com/example/models/.github/workflows/release.yml@refs/tags/v1")
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4102444800, 0),
		URIs: []*url.URL{who}, ExtraExtensions: []pkix.Extension{{Id: oidIssuer, Value: issuer}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	res := map[string]string{"name": "model.gguf", "algorithm": "SHA256", "digest": strings.Repeat("AB", 32)}
	s, ok := ReadSignature("m/model.sig", bundleFor(t, map[string]any{"certificate": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(der)}}, statementOf(res)))
	if !ok || s.SignedBy != who.String() || s.Issuer != "https://token.actions.githubusercontent.com" || s.WithKey {
		t.Fatalf("signature = %+v, ok %v", s, ok)
	}
	if r := s.Resources[0]; r.Algorithm != "sha256" || r.Digest != strings.Repeat("ab", 32) {
		t.Errorf("digest and algorithm are not normalised: %+v", r)
	}
	// A certificate that cannot be read costs the claim, not the signature.
	s, ok = ReadSignature("m/model.sig", bundleFor(t, map[string]any{"certificate": map[string]string{"rawBytes": "bm90IGEgY2VydA=="}}, statementOf(res)))
	if !ok || s.SignedBy != "" || len(s.Resources) != 1 {
		t.Errorf("with an unreadable certificate: %+v, ok %v", s, ok)
	}
}

// Plenty of files are called something.sig. Only a model signature is one.
func TestOtherFilesAreNotTakenForModelSignatures(t *testing.T) {
	good := statementOf(map[string]string{"name": "a", "algorithm": "sha256", "digest": "00"})
	other := statementOf()
	other["predicateType"] = "https://slsa.dev/provenance/v1"
	wrongType := bundleFor(t, map[string]any{}, good)
	wrongType = []byte(strings.Replace(string(wrongType), "application/vnd.in-toto+json", "text/plain", 1))
	for name, data := range map[string][]byte{
		"empty":             nil,
		"a GPG signature":   []byte("-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n"),
		"binary":            {0x89, 0x02, 0x33, 0x04, 0x00},
		"other JSON":        []byte(`{"mediaType":"application/json"}`),
		"another statement": bundleFor(t, map[string]any{}, other),
		"wrong payload":     wrongType,
		"payload not JSON":  []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"!!!"}}`),
	} {
		if s, ok := ReadSignature("x.sig", data); ok {
			t.Errorf("%s was read as a model signature: %+v", name, s)
		}
	}
	for p, want := range map[string]bool{"m/model.sig": true, "m/MODEL.SIG": true, "m/model.sigstore.json": true, "m/a.sigstore": true, "m/model.signature": false, "m/sig": false, "m/design.sigma": false} {
		if SignatureCandidate(p) != want {
			t.Errorf("SignatureCandidate(%q) = %v", p, !want)
		}
	}
	// Hostile entries are dropped: digests that are not hex, names that
	// are empty, control characters in what a certificate claims.
	s, ok := ReadSignature("x.sig", bundleFor(t, map[string]any{"publicKey": map[string]string{"hint": "k"}}, statementOf(
		map[string]string{"name": "ok.gguf", "algorithm": "sha256", "digest": "abcd"},
		map[string]string{"name": "bad.gguf", "algorithm": "sha256", "digest": "<script>"},
		map[string]string{"name": "", "algorithm": "sha256", "digest": "abcd"})))
	if !ok || len(s.Resources) != 1 || s.Resources[0].Name != "ok.gguf" || !s.WithKey {
		t.Errorf("signature = %+v", s)
	}
	if got := printable("ali\u202ece\x00\n@example.org"); got != "alice@example.org" {
		t.Errorf("printable = %q", got)
	}
	// A subject name cannot be used to point the comparison elsewhere.
	evil := Signature{Path: "a/b/model.sig", Model: "../../etc", Method: "files", Resources: []Resource{{Name: "x.gguf", Algorithm: "sha256", Digest: "00"}}}
	if c := Cover([]Signature{evil}, []File{{Path: "etc/x.gguf", SHA256: "00"}}); len(c) != 0 {
		t.Errorf("a signature reached outside its directory: %+v", c)
	}
}
