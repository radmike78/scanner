# Stage an evaluation database for recovery

Use **krino-recovery-stage** to move a signed PostgreSQL recovery point from protected offline media to an isolated Linux recovery workspace. The operator tool authenticates the source and verifies the private copy again before exposing the completed set. It has no SQL, restore command or database endpoint.

A dump can contain **all tenants**. A signature covers that entire dump and the audit checkpoint of **one named tenant**. Require database-wide recovery authorization even when you are checking only the evaluation tenant. Verify each additional audit history against its own retained checkpoint.

## Choose the right operation

- For a normal restart, stop and start the [local evaluation](evaluation.md). Keep its named volumes. Export needed evidence before any reset or uninstall.
- For a database recovery, drain the queue, stop intake and writers, and follow [the approved database backup procedure](platform-storage.md#verify-an-approved-backup-before-restore) with an authorized backup identity. Preserve the exact application revision and original backups. Use encrypted storage and transport. This tool supplies integrity checks and no encryption.
- Keep installation media, [offline software packages](offline-delivery.md), service identities, keys, external evidence and approved scanner snapshots under their respective custody procedures. A PostgreSQL dump does not capture these or the launcher's volume markers. Never expose a bootstrap login through the running evaluation socket.

## Prepare the recovery host

Build the operator tools from the trusted matching checkout on Linux, with an approved Go module cache for disconnected use.

```sh
umask 077
GOPROXY=off go build -mod=readonly -o bin/krino-recovery-stage ./cmd/krino-recovery-stage
GOPROXY=off go build -mod=readonly -o bin/krino-platform ./cmd/krino-platform
```

Use three separate mode 0700 directories with trusted, absolute, canonical paths. Require an unprivileged account, a private filesystem with directory sync and atomic rename, and exclusive custody. Exclude symlinks, bind aliases, overlapping trees and concurrent writers. Each file must have one hard link, be owned by the account and have mode 0400 or 0600.

1. Mount the source read-only as **MEDIA**. The staging tool reads exactly the following files. Extra files stay behind.
2. Protect a separate records directory containing **APPROVED_PUBLIC_KEY**, the independently trusted Ed25519 public key as canonical SubjectPublicKeyInfo PEM. Obtain **APPROVED_MANIFEST_SHA256** and **TENANT** from the current approved recovery register. Review revocation and rollback authorization. The signature alone cannot establish which revision is current.
3. Set **STAGE** to an existing private output root. Allow room for one full copy plus at least 16 MiB filesystem reserve. Provide additional space for PostgreSQL restore, indexes, logs and rollback. The default total copy limit is 1,024 MiB. Use an explicitly reviewed limit of 1–8,192 MiB and an external quota. The worker streams 128 KiB chunks under a ten-minute cooperative deadline. Keep independent resource limits for the host.

| Filename | Source |
|---|---|
| database.dump | Complete PostgreSQL custom-format dump |
| audit.log | Tenant audit archive from audit-backup, at most 1 GiB |
| checkpoint.json | Corresponding retained checkpoint, at most 2 KiB |
| manifest.json | Exact recovery-manifest output, including its newline, at most 4 KiB |
| manifest.sig | Raw 64-byte signature from the records custodian |

## Stage and check

```sh
set -eu
bin/krino-recovery-stage --input "$MEDIA" --destination "$STAGE" \
  --tenant "$TENANT" --key "$APPROVED_PUBLIC_KEY" \
  --approved-sha256 "$APPROVED_MANIFEST_SHA256" --max-mib 1024
COPY="$STAGE/$APPROVED_MANIFEST_SHA256/set"
bin/krino-platform verify-recovery --dump "$COPY/database.dump" \
  --tenant "$TENANT" --audit "$COPY/audit.log" --checkpoint "$COPY/checkpoint.json" \
  --manifest "$COPY/manifest.json" --signature "$COPY/manifest.sig" \
  --key "$APPROVED_PUBLIC_KEY" --approved-sha256 "$APPROVED_MANIFEST_SHA256"
```

Require **both commands to exit successfully**. The first command reserves the digest directory exclusively, copies to a private partial directory, syncs and revalidates the copy, then renames it to **set**. It refuses an existing reservation. Quarantine a failed or interrupted output, including any set left after a sync failure. Investigate before restaging to a fresh authorized root. Never recover from partial files.

A trusted custodian must check the contents before any restore. A signed dump may contain executable SQL. Follow the separate [isolated restore procedure](platform-storage.md#verify-an-approved-backup-before-restore) only with approved media and matching roles, privileges, PostgreSQL and application versions. Verify sample and local assessment bytes, audit prefixes, role isolation, source freshness and latest external checkpoints before cutover. Never run workers against both the original and recovered queues. This procedure does not replace live Podman volumes or authorize promotion.

## Reproduce the isolated exercise

Use a disposable unprivileged account with Linux, Go, Bash, Python 3, OpenSSL 3, PostgreSQL 17 client and server tools on PATH and trusted local scratch. Run from the checkout root.

```sh
go test -race -count=1 ./cmd/krino-recovery-stage
bash scripts/test_recovery_stage.sh
```

The script creates its own peer-only cluster with TCP disabled. It processes the shipped evaluation sample and a separate local fixture. It signs a real dump and evaluation audit checkpoint with a temporary test key, checks wrong-pin and duplicate refusal, stages the valid set, then restores only that generated dump into a second empty database. It checks both tenants' snapshots byte for byte, rejects cross-tenant reads in both directions and compares the evaluation audit and checkpoint. The expected refusals print error messages. Require the final success lines and exit zero. The script removes its disposable cluster. This is a controlled database exercise, with synthetic assessment content and no independent approval or production cutover.

## Back up and rehearse an upgrade from the launcher

The following procedure covers only the local rootless PostgreSQL 17 evaluation. It requires explicit database-wide authorization for both evaluation and local data. Keep the source checkout, approved database image, signed recovery files, all tenants' checkpoints and the independent trust register on protected, encrypted storage. Private keys stay outside the media. An operator-provided confirmation records intent in the command, with approval identity and authorization recorded separately in the site change record.

Use a trusted, unprivileged Linux account. Require an absolute 0700 parent for a new backup and a separate 0700 directory for the trusted public key. Use private scratch with at least 320 MiB free and reserve 576 MiB on the output filesystem. The container is network-isolated, restricted to two CPUs, 96 processes and 1536 MiB memory. The rehearsal uses a fresh 768 MiB database tmpfs, runs no processor and exits after verification. For larger workspaces use [platform recovery](platform-storage.md#verify-an-approved-backup-before-restore). Limits are 192 MiB for the compressed database, 32 MiB for the audit archive, 256 MiB for maintenance scratch and 420 seconds for the container.

### Export

Save reports, finish pending work, drain writers, stop services and verify the current image ID against the approved build for the source checkout. This operation starts a private PostgreSQL maintenance process on the original volume and shuts it down cleanly. Never use an untrusted image, a live volume or a shared host. No external socket is mounted or published.

```sh
set -eu
umask 077
./quickstart.sh stop
podman image inspect localhost/krino-eval-db:local --format '{{.Id}}'
./quickstart.sh maintenance backup "$BACKUP" --image "$APPROVED_DB_ID" --authorize-all-tenants
```

Use the 64 lowercase hexadecimal digits for the image ID. Record the source revision, image ID, schema and printed SHA-256 independently. Review the dump, source, tenant list and audit checkpoints. The manifest covers the whole database and the **evaluation tenant** audit anchor only. Independently preserve and verify the local tenant history. Keep private media, secrets, feed revisions, external evidence and candidate volumes separate. A dump contains executable database content. Verify its provenance and approve restoration before signing or rehearsing it.

```sh
openssl pkeyutl -sign -rawin -inkey "$CUSTODIAN_KEY" \
  -in "$BACKUP/manifest.json" -out "$BACKUP/manifest.sig"
```

### Rehearse recovery, upgrade and fallback

Use a separate isolated account with the approved original checkout and matching prebuilt database image. Verify the recovery manifest digest and independently trusted Ed25519 public key in canonical PEM form. Use files owned by the operator with mode 0400 or 0600 and single links. Run the following command once with the original image, then from the proposed target checkout with its matching approved image. No pull or build occurs.

```sh
./quickstart.sh maintenance rehearse "$BACKUP" --image "$APPROVED_DB_ID" \
  --authorize-all-tenants --approved-sha256 "$APPROVED_MANIFEST_SHA256" \
  --key "$APPROVED_PUBLIC_KEY"
```

Expect signature verification, a single-transaction restore, schema migration checks, six scoped login readiness checks and matching evaluation audit bytes and checkpoint. A wrong pin, modified data, a wrong signing key or incompatible migration must fail. The rehearsal never mounts the active database or starts workers. An upgrade test cannot authorize cutover. Repeat with the retained original image and backup to rehearse pre-change recovery. New events since backup need separate reconciliation. Do not point an older binary at an upgraded volume.

On failure keep the prior release and backups intact. Quarantine incomplete exports. Check that the image, service state, storage, authorized roles and recovery set match. Use the existing isolated staging and supervised recovery procedure for actual promotion. Repeat installation and authenticated checks after an approved upgrade. Retire disposable data with `./quickstart.sh uninstall --yes` only after separate deletion approval. This does not delete private media, independent records or backups.

For a controlled check without Podman, use `bash scripts/test_maintenance.sh` on a disposable Linux account with PostgreSQL 17 tools, Go and the dependencies listed above. This exercises real PostgreSQL, the launcher's archive handling and recovery script with a generated key. It is separate from the rootless lifecycle test in `scripts/test_evaluation.sh`.

### Rehearse a signing key change

A trusted custodian must approve the next key and the same recovery point independently. Retain the original signature and obtain a second raw signature over the exact same bytes. Keep public keys in the private trust directory, outside the media. The new fingerprint is the SHA-256 of canonical Ed25519 SubjectPublicKeyInfo DER. Verify it through the trusted register before rehearsal.

```sh
umask 077
openssl pkeyutl -sign -rawin -inkey "$NEXT_CUSTODIAN_KEY" \
  -in "$BACKUP/manifest.json" -out "$BACKUP/rotation.sig"
openssl pkey -pubin -in "$NEXT_PUBLIC_KEY" -outform DER | sha256sum
```

Run the receiving operation against the proposed target checkout and matching approved database image.

```sh
./quickstart.sh maintenance rehearse "$BACKUP" --image "$TARGET_DB_ID" \
  --authorize-all-tenants --approved-sha256 "$APPROVED_MANIFEST_SHA256" \
  --key "$APPROVED_PUBLIC_KEY" --next-key "$NEXT_PUBLIC_KEY" \
  --next-key-sha256 "$APPROVED_NEXT_DER_SHA256"
```

Both signatures must verify before initializing PostgreSQL. A repeated key, a mismatched new fingerprint or an invalid signature stops the rehearsal. A pass does not replace trusted records, revoke keys, upgrade the active volume or authorize release. Keep old public keys and their validity records for historical verification.

For a disposable cross-version development check, use a **reviewed, executable local ancestor** with an exact 40-character commit ID. Provide an approved local Go toolchain and a populated module cache for both revisions. No network fetching is required.

```sh
bash scripts/test_maintenance.sh --from-revision "$APPROVED_SOURCE_COMMIT"
```

The test creates disposable tenant data with the older platform binary, verifies fallback restoration with that binary, then restores the same signed dump using the target binary and both signing keys. Compare the printed original and restored schemas. Require successful scoped login checks and audit replay. The deliberate wrong-pin and wrong-signature cases must fail before PostgreSQL initialization.

## Cut over a stopped evaluation and verify fallback

Use this Linux procedure only for a drained PostgreSQL 17 evaluation with the three **demo** services. Use a separate, clean rootless recovery account. Stop recurring scan schedules, drain assessment and scanner queues, then stop the source and keep it offline. Permit no other writers, browser sessions or timers until the command has finished. Verify external checkpoints for **both** tenants and confirm that no writes followed the signed backup. Reconcile any newer events before attempting recovery. Approval for this procedure must cover both database copies and starting either exact service version. Use the new launcher for the whole operation, including restarts.

Prepare two [signed service kits](offline-console.md#connected-operator) from the approved source and target commits. Independently preinstall both sets of images by immutable ID in the recovery account, for example by retaining separately tagged builds while preparing the workstation. Preserve each set under separate site-controlled tags. Verify the exact IDs against both signed manifests. The launcher checks each archive and both sets of installed images. It never loads, retags, builds or pulls during cutover. Reserve space for both expanded databases, their WAL, indexes and retained images, with at least 4 GiB free after image installation. Provide protected scratch for the largest kit plus 320 MiB. Use the signed backup, trusted public key and approvals from the rehearsal above. Rehearse each approved combination first.

```sh
./quickstart.sh cutover upgrade --backup "$BACKUP" --key "$APPROVED_PUBLIC_KEY" \
  --approved-sha256 "$APPROVED_MANIFEST_SHA256" --authorize-all-tenants \
  --kit "$TARGET_KIT" --kit-pin "$TARGET_MANIFEST" --kit-signer-pin "$TARGET_SIGNER" \
  --prior-revision "$SOURCE_COMMIT" --prior-kit "$SOURCE_KIT" \
  --prior-kit-pin "$SOURCE_MANIFEST" --prior-kit-signer-pin "$SOURCE_SIGNER" \
  --authorize-fallback
```

The launcher reserves the account and restores the signed backup with the original image into an empty named volume. Only after verifying migrations, six role logins, tenant set, drained queue and evaluation audit replay does it restore a second copy with the candidate image. The candidate starts on loopback. A failed candidate restore or startup triggers a shutdown check before the prior services can start on their own verified copy. An uncertain shutdown blocks fallback. An invalid initial signature, corrupt kit or failed original restore stops the procedure before service startup.

**Exit zero** means the requested generation passed service readiness. **Nonzero** can mean the approved fallback is running. Require the printed fallback result, selected service manifest and revision, then check `./quickstart.sh status` and sign in. Verify tenant isolation, both histories and expected reports before reopening intake. Readiness checks do not prove external state recovery. There is no automatic rollback after users begin writing. Keep the original stopped and preserve backups and all volumes until a separate retention decision.

After `./quickstart.sh stop`, relaunch from the target launcher using the **selected** kit and its independent pins.

```sh
./quickstart.sh cutover resume --kit "$SELECTED_KIT" --kit-pin "$SELECTED_MANIFEST" \
  --kit-signer-pin "$SELECTED_SIGNER"
```

Use a private terminal to receive the new login key. Normal startup, reset and uninstall are disabled in this reserved account. The maintenance backup operation checks the selected database image and exports the active copy. Preserve `krino-eval-cutover`, `krino-eval-selected` and `krino-eval-restored-*`. These local records rely on exclusive store custody. Record selection and approvals independently. On interruption, missing selection, or failed fallback, check status, stop remaining services and quarantine the account. Investigate before retrying with fresh storage. Never prune one marker to switch databases.

`scripts/test_maintenance.sh --from-revision` exercises independent persistent PostgreSQL copies, wrong signatures, refusal to overwrite, restart and audit comparison. `python3 -B -m unittest discover -s scripts -p test_cutover.py` exercises signed service archives, simulated Podman failures and selection. A rootless workstation drill with the exact service builds remains necessary.
