# Private standalone build evidence

Run from a clean private Git checkout with the Go toolchain pinned in go.mod,
Python 3.11 or newer, trusted build tools and a fresh private directory.
Use a disposable build environment with no signing credentials. Prestage the
verified Go module cache for a disconnected build.

```sh
umask 077
mkdir -m 700 "$EVIDENCE"
GOPROXY=off python3 -B scripts/cli_provenance.py build "$EVIDENCE"
cp bin/krino "$EVIDENCE/krino"
```

The Linux amd64 CLI uses CGO disabled, read-only modules, VCS stamping and
trimmed paths. The producer checks linked Go checksums, build revision and
the CLI hash before generating the CycloneDX inventory and an unsigned
in-toto Statement v1 with a SLSA provenance v1 predicate. The builder ID
identifies this repository recipe. It does not authenticate a runner.
The statement records source and parameters, without claiming exhaustive
dependency or environment capture. Keep the matching checkout, toolchain,
module cache, source review, notices and independent build logs.

Private main CI retains the two JSON documents for seven days. It does not
upload the binary or sign a release. To reproduce, build the same revision
in a second clean checkout path and compare all three files with `cmp`.

## Offline verification

A release administrator must review and independently reproduce both
digests before signing the **exact bytes** of krino.intoto.json using an
approved external Ed25519 signer. Store the raw detached 64-byte signature
as krino.intoto.json.sig. Never copy the signing key into this repository,
a build environment, or an installation bundle. This is a signature on the
statement binding both subject digests. No public transparency log is used.

Use a trusted verifier checkout, a separately authenticated Ed25519 PEM
public key and the expected full Git revision from the change authority.
Use a protected read-only staging directory and a trusted system PATH with
OpenSSL 3.x. Require verification success before each installation or rollback.

```sh
python3 -B scripts/cli_provenance.py verify "$EVIDENCE" \
  --revision "$EXPECTED_REVISION" --public-key "$TRUSTED_PUBLIC_KEY"
```

This verifier only accepts the exact statement encoding emitted by this
recipe. Changing any artifact, revision, key or signature fails verification.
Protect the expected revision against rollback. A valid signature alone
cannot authorize a deployment. Release approval, key lifecycle, binary and
image distribution, complete offline bundles, license review and independent
supply-chain validation remain open. No SLSA level is asserted.

## Private offline evaluation package

For media transport after signing, use [export and import](offline-delivery.md).

On an approved Linux amd64 build host, use the exact clean private
checkout, locked Go toolchain, preloaded verified module cache, Git,
OpenSSL 3 and Python 3.11 or newer. The builder disables Go module
downloads. Use an empty 0700 destination outside the repository under
a trusted parent. Do not include credentials or production content.

```sh
umask 077
mkdir -m 700 "$OUTPUT"
python3 -B scripts/private_bundle.py build "$OUTPUT"
scripts/test_private_bundle.sh
```

The build produces `krino-linux-amd64.zip` and its **unsigned**
`krino-linux-amd64.intoto.json` statement. The ZIP contains the CLI and
platform executables, the platform OCI archive, both linked CycloneDX
SBOMs and unsigned build statements, license notices, deployment files,
guides and SHA256SUMS. The service still requires separately managed
PostgreSQL. Chart rendering requires the approved Helm or Kustomize
tool and the renderer also uses Python. Feeds, trust material, customer
data, model files, third-party scanner binaries, the Go toolchain and a
container runtime are excluded. This is not a full disconnected site.

The regression script performs two builds, compares bytes, checks internal
hashes and exercises signature verification with a disposable key. It
never produces a release signature. Reproducibility also depends on the
host Python and compression library versions and module license files.
Human license and redistribution clearance is still required.

An independent approved signer must review the source revision and build,
then sign the exact outer statement with Ed25519. Keep the 64-byte
detached signature as `krino-linux-amd64.intoto.json.sig` beside the
archive. Transfer to an exclusive private staging area. Before opening
the ZIP, verify using a separately trusted checkout and independently
approved public key and revision. Do not trust a verifier, key or revision
from the transfer itself.

```sh
python3 -B scripts/private_bundle.py verify "$OUTPUT" --revision "$REVISION" --public-key "$TRUSTED_KEY"
```

The verifier hashes the entire archive before any extraction. Reject a
failed check. Maintain exclusive custody between verification and use.
After safe extraction to an empty private directory, verify SHA256SUMS.
Outer package verification does not replace the separate artifact
signature checks, registry manifest signing, administrator acceptance,
rollback protection or independent supply-chain assessment.
