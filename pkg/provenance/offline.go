package provenance

import "github.com/radmike78/scanner/pkg/provenance/blobproof"

type PrivateProof = blobproof.PrivateProof

// VerifyPrivate verifies pinned offline signatures and optional SBOM attestations.
func VerifyPrivate(artifact, key, signature, attestation, sbom []byte, pin string) (PrivateProof, error) {
	return blobproof.VerifyPrivate(artifact, key, signature, attestation, sbom, pin)
}
