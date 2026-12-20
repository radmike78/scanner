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
