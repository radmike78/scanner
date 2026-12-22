package modelfile

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"
)

// A model signature says which files a model is made of and what each one
// contained when it was signed. The format read here is OpenSSF Model
// Signing: a Sigstore bundle holding a signed statement that lists every
// file with its digest. The Coalition for Secure AI's guidance on signing
// model artifacts is built on it.
//
// Krino compares the files in an image with what a signature lists. That
// shows whether a model file has changed since it was signed. It does not
// show who signed it: checking a signer needs the identity or key you
// expect, and Krino is not given one. The report says so.

// MaxSignature is the largest signature file read. A signature lists one
// line per file, so even a model of many thousands of files is far smaller.
const MaxSignature = 16 << 20

const (
	bundlePrefix   = "application/vnd.dev.sigstore.bundle"
	statementMedia = "application/vnd.in-toto+json"
	// The predicate current tools write, and the one they wrote before it.
	predicateNow    = "https://model_signing/signature/v1.0"
	predicateBefore = "https://model_signing/Digests/v0.1"
	maxResources    = 200000
)

// Signature is one model signature file found in an image.
type Signature struct {
	Path string `json:"path"`
	// Model is the name the signature gives the model it covers.
	Model string `json:"model,omitempty"`
	// Method is how the files were hashed: "files" is one digest per file.
	Method    string     `json:"method,omitempty"`
	Resources []Resource `json:"resources,omitempty"`
	// SignedBy is who the signature says made it, as the signature words
	// it. Krino has not checked the claim.
	SignedBy string `json:"signed_by_claim,omitempty"`
	// Issuer is who vouched for that identity, when the signature says.
	Issuer string `json:"issuer_claim,omitempty"`
	// WithKey is set when it was made with a bare key and names no one.
	WithKey bool `json:"made_with_a_key,omitempty"`
}

// Resource is one file a signature covers.
type Resource struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
}

// SignatureCandidate reports whether a path is named like a signature.
func SignatureCandidate(p string) bool {
	base := strings.ToLower(path.Base(p))
	return strings.HasSuffix(base, ".sig") || strings.HasSuffix(base, ".sigstore") || strings.HasSuffix(base, ".sigstore.json")
}

type bundle struct {
	MediaType string `json:"mediaType"`
	Material  struct {
		PublicKey   *struct{} `json:"publicKey"`
		Certificate *struct {
			Raw string `json:"rawBytes"`
		} `json:"certificate"`
		Chain *struct {
			Certificates []struct {
				Raw string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
	} `json:"verificationMaterial"`
	Envelope struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
	} `json:"dsseEnvelope"`
}

type statement struct {
	Subject []struct {
		Name string `json:"name"`
	} `json:"subject"`
	PredicateType string `json:"predicateType"`
	Predicate     struct {
		Resources     []Resource `json:"resources"`
		Serialization struct {
			Method string `json:"method"`
		} `json:"serialization"`
	} `json:"predicate"`
}

// ReadSignature reads a model signature. It returns false for a file that
// is not one: many other things are called something.sig.
func ReadSignature(p string, data []byte) (Signature, bool) {
	var b bundle
	if len(data) == 0 || len(data) > MaxSignature || json.Unmarshal(data, &b) != nil {
		return Signature{}, false
	}
	if !strings.HasPrefix(b.MediaType, bundlePrefix) || b.Envelope.PayloadType != statementMedia {
		return Signature{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(b.Envelope.Payload)
	if err != nil {
		return Signature{}, false
	}
	var st statement
	if json.Unmarshal(raw, &st) != nil || (st.PredicateType != predicateNow && st.PredicateType != predicateBefore) {
		return Signature{}, false
	}
	s := Signature{Path: p, Method: st.Predicate.Serialization.Method}
	if len(st.Subject) > 0 {
		s.Model = clip(st.Subject[0].Name, 200)
	}
	for i, r := range st.Predicate.Resources {
		if i >= maxResources {
			break
		}
		digest := strings.ToLower(r.Digest)
		if _, err := hex.DecodeString(digest); err != nil || len(digest) > 128 || len(r.Name) > 4096 || r.Name == "" {
			continue
		}
		s.Resources = append(s.Resources, Resource{Name: r.Name, Algorithm: strings.ToLower(clip(r.Algorithm, 32)), Digest: digest})
	}
	var cert string
	switch {
	case b.Material.Certificate != nil:
		cert = b.Material.Certificate.Raw
	case b.Material.Chain != nil && len(b.Material.Chain.Certificates) > 0:
		cert = b.Material.Chain.Certificates[0].Raw
	case b.Material.PublicKey != nil:
		s.WithKey = true
	}
	if cert != "" {
		s.SignedBy, s.Issuer = claims(cert)
	}
	return s, true
}

// Sigstore records who asked for a signing certificate in these extensions:
// the first is the older, plain-text form of the second.
var (
	oidIssuerOld = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuer    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

// claims reads who a signing certificate names. Nothing here is checked
// against a trusted authority: it is what the file says about itself.
func claims(rawBase64 string) (who, issuer string) {
	der, err := base64.StdEncoding.DecodeString(rawBase64)
	if err != nil {
		return "", ""
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", ""
	}
	switch {
	case len(c.EmailAddresses) > 0:
		who = c.EmailAddresses[0]
	case len(c.URIs) > 0:
		who = c.URIs[0].String()
	case c.Subject.CommonName != "":
		who = c.Subject.CommonName
	}
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(oidIssuer):
			var v string
			if _, err := asn1.Unmarshal(e.Value, &v); err == nil {
				issuer = v
			}
		case e.Id.Equal(oidIssuerOld) && issuer == "":
			issuer = string(e.Value)
		}
	}
	return printable(clip(who, 200)), printable(clip(issuer, 200))
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// printable drops anything that is not ordinary visible text, so a value
// read from a file cannot carry control characters into a report.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, s)
}

// CoverState says how a model file stands against the signatures found.
type CoverState string

const (
	// Matches: a signature lists the file and its contents are the same.
	Matches CoverState = "matches"
	// Differs: a signature lists the file with different contents.
	Differs CoverState = "differs"
	// NotCompared: a signature lists the file, but in a way Krino does
	// not compare (hashed in pieces, or with another algorithm).
	NotCompared CoverState = "not_compared"
)

// Coverage is what the signatures say about one model file.
type Coverage struct {
	Signature string     `json:"signature"`
	State     CoverState `json:"state"`
}

// Cover matches model files against signatures. A signature sits in the
// model's directory or the one above it, and names files relative to the
// model's directory. A file no signature lists is absent from the result.
func Cover(sigs []Signature, files []File) map[string]Coverage {
	byPath := map[string]File{}
	for _, f := range files {
		byPath[f.Path] = f
	}
	out := map[string]Coverage{}
	for _, s := range sigs {
		dir := path.Dir(s.Path)
		roots := []string{dir}
		if s.Model != "" && !strings.ContainsAny(s.Model, "/\\") && s.Model != "." && s.Model != ".." {
			roots = append(roots, path.Join(dir, s.Model))
		}
		// The model's directory is the one more of the listed files are in.
		root, best := "", 0
		for _, r := range roots {
			n := 0
			for _, res := range s.Resources {
				if _, ok := byPath[path.Join(r, res.Name)]; ok {
					n++
				}
			}
			if n > best {
				root, best = r, n
			}
		}
		if best == 0 {
			continue
		}
		for _, res := range s.Resources {
			full := path.Join(root, res.Name)
			f, ok := byPath[full]
			if !ok {
				continue
			}
			state := NotCompared
			if s.Method == "files" && res.Algorithm == "sha256" && f.SHA256 != "" {
				state = Differs
				if f.SHA256 == res.Digest {
					state = Matches
				}
			}
			// One signature that matches is enough; a mismatch outranks
			// one that could not be compared.
			if prev, seen := out[full]; seen && (prev.State == Matches || (prev.State == Differs && state != Matches)) {
				continue
			}
			out[full] = Coverage{Signature: s.Path, State: state}
		}
	}
	return out
}
