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
