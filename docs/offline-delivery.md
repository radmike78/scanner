# Carry a private evaluation package between sites

Use **export** to copy just the approved Linux amd64 package onto private media. Use **import** to check the same package again at the receiving site. Both commands leave the active release and running services untouched.

## Before transfer

1. Follow [the private build procedure](cli-build.md#private-offline-evaluation-package). Require an independently approved source revision, reproducible archive, detached Ed25519 approval of the exact outer statement and approved SHA-256 of the installer. Obtain the revision, trusted installer, its digest and the verification key through channels independent of the transport. Check revocation and rollback policy before each transaction. A previous valid signature cannot authorize rollback.
2. At both sites use a dedicated unprivileged Linux account, trusted Python 3.11+, OpenSSL 3, encrypted local POSIX storage and a trusted PATH. Use absolute canonical paths without links. Keep the build key **public only**, separate from the media and destination. Use disjoint private directories under operator-controlled parents, each owned by the account with mode 0700. Use new roots for transfers. Require locking, atomic rename, an exclusive chain of custody and 1 GiB free on each output volume. Preserve private owner and permissions across the boundary.
3. Pin the approved verification application before using it on either side. The trusted verifier must support export and import. Never bootstrap trust from the removable copy.

```sh
set -eu
umask 077
test "$(sha256sum < "$INSTALLER" | cut -d' ' -f1)" = "$APPROVED_INSTALLER_SHA256"
```

## Sending site

The build directory must contain the archive, outer statement, detached signature and matching installer as private regular files with one link each. Extra build files stay behind.

```sh
mkdir -m 700 "$OUTBOX"
python3 -ISB "$INSTALLER" export "$BUNDLE" --revision "$REVISION" \
  --public-key "$BUILD_KEY" --installer-sha256 "$APPROVED_INSTALLER_SHA256" --output "$OUTBOX"
```

Retain the printed inventory SHA-256 in the approved change record. Transfer only `$OUTBOX/delivery-$REVISION` with its five files. The directory contains the four original files and a deterministic inventory. This inventory lists sizes and hashes, both linked SBOM digests, platform image and prerequisite identities. It conveys no trust by itself.

## Receiving site

Set MEDIA to the transferred delivery directory. Repeat the independent verifier check above. Use the expected revision and key supplied by the change authority, never values taken from the inventory.

```sh
mkdir -m 700 "$INBOX"
python3 -ISB "$INSTALLER" import "$MEDIA" --revision "$REVISION" \
  --public-key "$BUILD_KEY" --installer-sha256 "$APPROVED_INSTALLER_SHA256" --output "$INBOX"
BUNDLE="$INBOX/delivery-$REVISION"
python3 -ISB "$INSTALLER" verify "$BUNDLE" --revision "$REVISION" --public-key "$BUILD_KEY"
```

Expect matching inventory hashes and successful signature verification. On either side, the verifier copies a bounded set of files into private scratch, verifies the signed statement against the copied ZIP, validates archive paths, types and checksums, compares both build statements and matches the internal and detached installers to the trusted pin. Import also rejects unexpected files and compares the recomputed inventory byte for byte. A changed signature, mismatched revision, failed resource check or existing destination stops delivery. Keep rejected media isolated. Do not edit its checksums or replace an existing delivery. Archive and investigate incomplete transfers before retrying to a fresh output directory.

Only after separate authorization follow [offline installation and rollback](administrator-acceptance.md#disconnected-private-evaluation-install-and-rollback). Repeat verification before installation, rollback and use. This package covers the standalone CLI, PostgreSQL assessment service and its OCI image. Provision PostgreSQL, credentials, mirrors, runtime, [signed feeds](feeds.md), scanners and their licenses separately. The rootless browser demo has a separate installation path. These commands neither start a scanner nor install a complete air-gapped site.

## Engineering checks

Run `python3 -B -m unittest discover -s scripts -p test_private_delivery.py` for controlled transfer, substitution, lock and capacity tests. On an unprivileged supported Linux amd64 build host with verified module cache, run `scripts/test_private_bundle.sh` for the two-build exercise using disposable credentials. Test identities cannot approve a release.
