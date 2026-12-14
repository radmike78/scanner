// Package provenance looks for evidence of who built an image and whether it
// was signed: Sigstore signatures, in-toto attestations such as SLSA
// provenance, and attached SBOMs.
//
// This matters to a plan of attack in two places. Before trusting the image
// you are scanning, and — the one most tools skip — before trusting the image
// a fix tells you to move to. A rebuild onto an unsigned base from an
// unexpected publisher swaps a known flaw for an unknown supply-chain risk.
//
// Finding a signature is not verifying one. A signature proves only that
// someone signed; which someone is the question, and it needs a policy (the
// expected signer identity and issuer, or a public key). Without one, this
// package reports "found, not verified", and says what to pass to verify.
// Verification is delegated to cosign, the Sigstore reference client, when it
// is installed; Krino does not reimplement signature verification.
package provenance

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/radmike78/scanner/pkg/asset"

	"github.com/radmike78/scanner/internal/child"
)

// Policy is who is expected to have signed the image.
type Policy struct {
	// Identity and Issuer are a keyless (Fulcio) signer: for example
	// "https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1"
	// and "https://token.actions.githubusercontent.com". Identity may be a
	// regular expression.
	Identity string
	Issuer   string
	// Key is a public key file, for key-based signing.
	Key string
}

func (p Policy) set() bool { return (p.Identity != "" && p.Issuer != "") || p.Key != "" }

// Runner runs the verifier. Tests replace it.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

func execRunner(ctx context.Context, name string, args ...string) (string, error) {
	if name != "cosign" || len(args) == 0 || args[0] != "verify" {
		return "", errors.New("unsupported verifier")
	}
	// Only the exit status is evidence. Verifier diagnostics may include credentials.
	_, err := child.Capture(ctx, "cosign", args, nil)
	return "", err
}

// Registry is the part of a registry client the check needs. Tests replace it.
type Registry interface {
	Exists(ref name.Reference) bool
	Referrers(d name.Digest) ([]v1.Descriptor, error)
	Index(ref name.Reference) (*v1.IndexManifest, error)
	Manifest(ref name.Reference) (*v1.Manifest, error)
}

// Remote is the real registry client.
type Remote struct {
	Ctx      context.Context
	Keychain authn.Keychain
}

func (r Remote) opts() []remote.Option {
	kc := r.Keychain
	if kc == nil {
		kc = authn.DefaultKeychain
	}
	return []remote.Option{remote.WithContext(r.Ctx), remote.WithAuthFromKeychain(kc)}
}

func (r Remote) Exists(ref name.Reference) bool {
	_, err := remote.Head(ref, r.opts()...)
	return err == nil
}

func (r Remote) Referrers(d name.Digest) ([]v1.Descriptor, error) {
	idx, err := remote.Referrers(d, r.opts()...)
	if err != nil {
		return nil, err
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	return m.Manifests, nil
}

func (r Remote) Index(ref name.Reference) (*v1.IndexManifest, error) {
	desc, err := remote.Get(ref, r.opts()...)
	if err != nil {
		return nil, err
	}
	if !desc.MediaType.IsIndex() {
		return nil, nil
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	return idx.IndexManifest()
}

func (r Remote) Manifest(ref name.Reference) (*v1.Manifest, error) {
	img, err := remote.Image(ref, r.opts()...)
	if err != nil {
		return nil, err
	}
	return img.Manifest()
}

// Options configure Check.
type Options struct {
	Registry Registry
	Policy   Policy
	Run      Runner
}

// Check gathers the supply-chain evidence for ref, an image reference, whose
// platform manifest has the given digest.
func Check(ctx context.Context, ref, digest string, opt Options) (*asset.Provenance, error) {
	if opt.Run == nil {
		opt.Run = execRunner
	}
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	repo := parsed.Context()
	p := &asset.Provenance{}
	hex := strings.TrimPrefix(digest, "sha256:")

	// 1. Cosign's tag convention: sha256-<hex>.sig / .att / .sbom.
	p.Checked = append(p.Checked, "cosign signature, attestation and SBOM tags")
	for suffix, what := range map[string]string{".sig": "sig", ".att": "att", ".sbom": "sbom"} {
		if opt.Registry.Exists(repo.Tag("sha256-" + hex + suffix)) {
			switch what {
			case "sig":
				p.Signatures = append(p.Signatures, "cosign signature tag sha256-"+short(hex)+".sig")
			case "att":
				p.Attestations = append(p.Attestations, "cosign attestation tag (predicate types not read)")
			case "sbom":
				p.SBOM = true
			}
		}
	}

	// 2. OCI 1.1 referrers: Sigstore bundles, in-toto statements, SBOMs.
	if d, err := name.NewDigest(repo.Name() + "@" + digest); err == nil {
		p.Checked = append(p.Checked, "OCI referrers")
		if refs, err := opt.Registry.Referrers(d); err == nil {
			for _, r := range refs {
				at := r.ArtifactType
				switch {
				case strings.Contains(at, "sigstore.bundle"):
					p.Signatures = append(p.Signatures, "Sigstore bundle referrer "+short(r.Digest.Hex))
				case strings.Contains(at, "in-toto"):
					p.Attestations = append(p.Attestations, predicate(r.Annotations, "in-toto attestation referrer"))
				case strings.Contains(at, "spdx"), strings.Contains(at, "cyclonedx"):
					p.SBOM = true
				case strings.Contains(at, "notary"), strings.Contains(at, "jws"):
					p.Signatures = append(p.Signatures, "Notary signature referrer "+short(r.Digest.Hex))
				}
			}
		}
	}

	// 3. BuildKit attestations, stored beside the image in its index.
	if _, isDigest := parsed.(name.Digest); !isDigest {
		p.Checked = append(p.Checked, "BuildKit attestation manifests in the image index")
		if idx, err := opt.Registry.Index(parsed); err == nil && idx != nil {
			for _, m := range idx.Manifests {
				if m.Annotations["vnd.docker.reference.type"] != "attestation-manifest" || m.Annotations["vnd.docker.reference.digest"] != digest {
					continue
				}
				man, err := opt.Registry.Manifest(repo.Digest(m.Digest.String()))
				if err != nil {
					continue
				}
				for _, l := range man.Layers {
					pt := l.Annotations["in-toto.io/predicate-type"]
					switch {
					case strings.Contains(pt, "spdx"), strings.Contains(pt, "cyclonedx"):
						p.SBOM = true
						p.Attestations = append(p.Attestations, "BuildKit SBOM ("+pt+")")
					case pt != "":
						p.Attestations = append(p.Attestations, "BuildKit "+label(pt)+" ("+pt+")")
					}
				}
			}
		}
	}
	sort.Strings(p.Signatures)
	sort.Strings(p.Attestations)

	p.Verified, p.Detail = verify(ctx, repo.Name()+"@"+digest, p, opt)
	return p, nil
}

func verify(ctx context.Context, ref string, p *asset.Provenance, opt Options) (string, string) {
	if len(p.Signatures) == 0 {
		return "not_verified", "no signature found, so nothing proves who published this image"
	}
	if !opt.Policy.set() {
		return "not_verified", "a signature exists, but no signer was named to check it against; " +
			"pass --signed-by and --signed-by-issuer (keyless) or --signing-key to verify who signed it"
	}
	args := []string{"verify"}
	if opt.Policy.Key != "" {
		args = append(args, "--key", opt.Policy.Key)
	} else {
		args = append(args, "--certificate-identity-regexp", opt.Policy.Identity, "--certificate-oidc-issuer", opt.Policy.Issuer)
	}
	args = append(args, ref)
	out, err := opt.Run(ctx, "cosign", args...)
	if err != nil {
		if strings.Contains(err.Error(), "executable file not found") {
			return "not_verified", "cosign is not installed, so the signature could not be verified"
		}
		return "failed", "signature verification failed: " + firstLine(out, err)
	}
	who := opt.Policy.Identity
	if opt.Policy.Key != "" {
		who = "the key in " + opt.Policy.Key
	}
	return "verified", "signed by " + who
}

func predicate(ann map[string]string, fallback string) string {
	if pt := ann["in-toto.io/predicate-type"]; pt != "" {
		return label(pt) + " (" + pt + ")"
	}
	return fallback
}

func label(pt string) string {
	switch {
	case strings.Contains(pt, "slsa.dev/provenance"):
		return "SLSA provenance"
	case strings.Contains(pt, "vuln"):
		return "vulnerability scan attestation"
	case strings.Contains(pt, "openvex"):
		return "OpenVEX attestation"
	}
	return "attestation"
}

func short(hex string) string {
	if len(hex) > 12 {
		return hex[:12]
	}
	return hex
}

func firstLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return fmt.Sprint(err)
}
