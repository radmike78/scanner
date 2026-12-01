package provenance

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

type fakeRegistry struct {
	tags      map[string]bool
	referrers []v1.Descriptor
	index     *v1.IndexManifest
	manifests map[string]*v1.Manifest
}

func (f fakeRegistry) Exists(ref name.Reference) bool { return f.tags[ref.Identifier()] }
func (f fakeRegistry) Referrers(name.Digest) ([]v1.Descriptor, error) {
	return f.referrers, nil
}
func (f fakeRegistry) Index(name.Reference) (*v1.IndexManifest, error) { return f.index, nil }
func (f fakeRegistry) Manifest(ref name.Reference) (*v1.Manifest, error) {
	if m, ok := f.manifests[ref.Identifier()]; ok {
		return m, nil
	}
	return nil, errors.New("not found")
}

func hash(s string) v1.Hash { h, _ := v1.NewHash(s); return h }

func TestNothingFoundSaysSoWithItsScope(t *testing.T) {
	p, err := Check(context.Background(), "registry.example/app:1", digest, Options{Registry: fakeRegistry{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Signatures) != 0 || p.Verified != "not_verified" || !strings.Contains(p.Detail, "no signature found") || len(p.Checked) != 3 {
		t.Errorf("provenance = %+v", p)
	}
}

func TestFoundIsNotVerifiedWithoutAPolicy(t *testing.T) {
	reg := fakeRegistry{
		tags: map[string]bool{"sha256-" + strings.TrimPrefix(digest, "sha256:") + ".sig": true},
		referrers: []v1.Descriptor{
			{ArtifactType: "application/vnd.dev.sigstore.bundle.v0.3+json", Digest: hash("sha256:2222222222222222222222222222222222222222222222222222222222222222")},
			{ArtifactType: "application/vnd.in-toto+json", Annotations: map[string]string{"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}},
		},
	}
	p, _ := Check(context.Background(), "registry.example/app:1", digest, Options{Registry: reg})
	if len(p.Signatures) != 2 || p.Verified != "not_verified" || !strings.Contains(p.Detail, "--signed-by") {
		t.Errorf("provenance = %+v", p)
	}
	if len(p.Attestations) != 1 || !strings.HasPrefix(p.Attestations[0], "SLSA provenance") {
		t.Errorf("attestations = %v", p.Attestations)
	}
}

func TestBuildKitAttestationsInTheIndexAreRead(t *testing.T) {
	att := hash("sha256:3333333333333333333333333333333333333333333333333333333333333333")
	reg := fakeRegistry{
		index: &v1.IndexManifest{Manifests: []v1.Descriptor{
			{MediaType: types.OCIManifestSchema1, Digest: hash(digest)},
			{MediaType: types.OCIManifestSchema1, Digest: att, Annotations: map[string]string{
				"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": digest}},
		}},
		manifests: map[string]*v1.Manifest{att.String(): {Layers: []v1.Descriptor{
			{Annotations: map[string]string{"in-toto.io/predicate-type": "https://slsa.dev/provenance/v0.2"}},
			{Annotations: map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"}},
		}}},
	}
	p, _ := Check(context.Background(), "registry.example/app:1", digest, Options{Registry: reg})
	if !p.SBOM || len(p.Attestations) != 2 {
		t.Errorf("provenance = %+v", p)
	}
}

func TestVerificationUsesCosignWithThePolicy(t *testing.T) {
	reg := fakeRegistry{tags: map[string]bool{"sha256-" + strings.TrimPrefix(digest, "sha256:") + ".sig": true}}
	var got []string
	run := func(_ context.Context, name string, args ...string) (string, error) {
		got = append([]string{name}, args...)
		return "Verification for registry.example/app ...", nil
	}
	pol := Policy{Identity: "https://github.com/org/app/.github/workflows/release.yml@.*", Issuer: "https://token.actions.githubusercontent.com"}
	p, _ := Check(context.Background(), "registry.example/app:1", digest, Options{Registry: reg, Policy: pol, Run: run})
	if p.Verified != "verified" {
		t.Errorf("provenance = %+v", p)
	}
	cmd := strings.Join(got, " ")
	if !strings.Contains(cmd, "cosign verify --certificate-identity-regexp") || !strings.HasSuffix(cmd, "registry.example/app@"+digest) {
		t.Errorf("command = %q: it must verify the digest, never a mutable tag", cmd)
	}

	fail := func(context.Context, string, ...string) (string, error) {
		return "Error: no matching signatures: certificate identity mismatch", errors.New("exit status 1")
	}
	p, _ = Check(context.Background(), "registry.example/app:1", digest, Options{Registry: reg, Policy: pol, Run: fail})
	if p.Verified != "failed" || !strings.Contains(p.Detail, "no matching signatures") {
		t.Errorf("provenance = %+v", p)
	}
}
