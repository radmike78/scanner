# Offline package trials and independent image comparisons

These tools are for separate operator accounts in an approved lab. They cannot issue deployment approval. Keep keys, assessment files and receipts private. A package trial and a comparison of two image assessments are separate experiments. No software links a trial to a new image build yet.

## Compare a baseline with an independently assessed candidate

Run the Linux CLI on an assessment worker outside the installer's trust boundary. Restrict this account to one tenant. Mount the evidence read-only, provide its own private work directory and disable external networking. Do not put installer credentials or producer signing keys on the assessment worker.

1. For each immutable image, retain the original private input directory used by `krino attest-images`. It must contain the exact `results.json`, `results.sig`, `policy.json`, `policy.sig` and all digest-named report, inventory, configuration and database objects. Add the producer's signed output as `snapshot` and `snapshot.sig`. Each policy must cover one image and all four engines. The manifest must change. Application, platform, engine versions, configurations, feed bytes and validity periods must match. Capture the candidate strictly later.
2. Provision a separate directory with `producer.pem` and `reviewer.pem` from your trust store and an independent 32-byte Ed25519 `assessor.seed`. Use distinct keys. Use canonical public key PEM with PKIX DER. The three directories must be distinct, owned by the worker and mode 0700. Use single-link regular files with mode 0600 or 0400.
3. The reviewer signs the exact bytes of `change.json` and supplies the 64-byte detached `change.sig`. Replace each placeholder below. Snapshot digests cover the exact signed files. The assessor key digest covers its public DER. Use lowercase SHA-256 without prefixes. Keep the approval for this comparison separate from execution permissions.

```json
{
  "schema": "krino.image-change/v1",
  "tenant": "example-lab",
  "before_sha256": "<baseline digest>",
  "after_sha256": "<candidate digest>",
  "assessor_key_sha256": "<independent assessor>",
  "ecosystem": "deb",
  "package": "example-data",
  "installed": "1.0",
  "candidate": "1.1",
  "advisory": "DEMO-DATA",
  "expires_at": "<UTC RFC3339 deadline>"
}
```

```bash
umask 077
krino assure-images --before "$BASELINE" --after "$CANDIDATE" \
  --authority "$AUTHORITY" --output "$PRIVATE_OUTPUT/comparison.json"
openssl pkeyutl -verify -pubin -inkey "$TRUSTED_ASSESSOR_PEM" -rawin \
  -in "$PRIVATE_OUTPUT/comparison.json" -sigfile "$PRIVATE_OUTPUT/comparison.json.sig"
```

Untrusted, expired, incomplete or incomparable inputs fail before signing. A valid comparison with unexpected package changes, no explicit undisputed affected baseline observation for the target, or any candidate findings emits signed holds and exits nonzero. Inspect these receipts separately even after a nonzero exit. Reject incomplete output pairs. Recheck the trusted assessor, tenant, approved order, exact artifact identities, production denial, holds and validity before using a receipt. Newly reported observations are per-engine differences, which may include changes in detection or component identity. They are not proof that a patch introduced a defect. A successful comparison alone cannot establish independent execution, functional correctness, rollback, whole-system security or closure.

## Run a disposable package trial

Use the [existing local preflight preparation](README.md) for Podman isolation, trusted offline builds, key separation, signed campaign inputs and persistent nonce storage. Build a dedicated execution image including an approved read-only catalog at `/opt/krino/packages/catalog.json` and artifacts alongside it. Ansible Builder stages the fixed package role and worker code. The reviewed base must already contain the catalog. Before admitting it, independently verify vendor signatures, repository metadata validity, architecture, stream, advisory applicability, support terms and redistribution permissions. The worker checks local pins. It cannot authenticate the upstream mirror.

The catalog has exactly three fields. For APT use

```json
{"repository":"lab-only","distribution":"debian-13","artifacts":{"baseline.deb":"<sha256>","candidate.deb":"<sha256>"}}
```

Use the same host assessment, inventory, signed permit fields and lifecycle as the legacy lab preflight, with a **new nonce**, schema `krino.package-lab/v1` and an additional `plan` object. Sign the entire permit separately. One example follows.

```json
{
  "scope":{"ecosystem":"deb","distribution":"debian-13","platform":"linux/amd64","stream":"trixie"},
  "advisories":{"DEMO-DATA":"LAB-1"},
  "restart":"none",
  "recovery":"restore-original",
  "test_profile":"apt-private-root/v1",
  "repository":"lab-only",
  "catalog_sha256":"<SHA-256 of catalog.json>"
}
```

Every advisory must be in the campaign, with the matching reference ID in each observation's advisory evidence and a vendor patch, vendor backport or upgrade fix path. The recovery reference must match the maintenance record. The test permit expires before the maintenance window. Production host access, service restarts and reboots are unavailable.

```bash
umask 077
krino package-lab --state "$PRIVATE_STATE"
```

- **APT** supports Debian 12 bookworm and Debian 13 trixie with separate stream checks. Ubuntu 24.04 noble has a matching profile and awaits live testing. The disposable image must provide Ansible Runner, apt-get, dpkg, dpkg-deb and dpkg-query. Only administrator-approved, script-free architecture-all data packages with flat nonexecutable files in `usr/share/PACKAGE/` and ownership compatible with the unprivileged worker are eligible. Artifacts and each expanded tar stream are limited to 4 MiB. No privileged ownership emulation is available. APT simulates dependency resolution offline. The role runs dpkg as a non-root user with a private database and scratch root, checks installed files and package health, and reinstalls the original. No dependency downloads or remote targets. A failed run discards the scratch environment. Require all five checks and `package_rehearsed`.
- **DNF** is a resolution-only implementation awaiting an EL9 lab. Use `dnf-resolution/v1`, `rpm`, `el9-baseos`, `rhel-9`, `rocky-9` or `almalinux-9` as appropriate, with only `candidate.rpm` in artifacts. Provide DNF 4 and RPM Python bindings, rpmkeys, the approved keyring and the installed baseline. The worker checks the installed EVR and uses the local RPM only. It must reject dependency side effects. No transaction is committed. A successful resolution returns `resolution_only`.
- **Administrator acceptance** still requires a disposable VM per approved OS and stream, snapshots, verified vendor packages, a test application, an independent assessment account, separate keys and a recovery operator. Collect signed pre/post inventories, scanner findings, dependency, performance, configuration and application test logs, service restart or reboot evidence, error containment and proof of recovery. No guest control or independent live rescanning is included here.

For an isolated non-root Debian 13 account with the locked Runner dependencies, run `python3 -IB deploy/automation/test_package.py`. For the dedicated public-input rootless smoke job only, build the [pinned Python lab](lab/README.md) then run `bash deploy/automation/package-smoke.sh "$image"`. That test authorizes a single disposable image using temporary test credentials. Its data packages and advisory are inert.

The local Debian test additionally exercises epoch and distribution revision
ordering. It introduces a permission change on an inert candidate file after
installation. The worker must reject executable payloads, unexpected links,
additional files and byte changes, then verify restoration of the baseline
revision and payload. This is a separate postflight in the same trust boundary.
It provides no assurance of a vendor backport or independent VM recovery. Never supply customer artifacts to public CI.
