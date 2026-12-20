# Replace an approved image base offline

Use **rebase-oci** on a Linux worker when you have the original OCI image, its exact base and an approved same-release replacement. You do not need source files or a Containerfile. The command builds a new local OCI archive from verified layers, inventories it and leaves it **held**. It never runs image code, contacts a registry, modifies the original, publishes or deploys.

## When this works

- Use single-platform OCI layout tar archives for Linux amd64, arm64 or arm64/v8. Pin each platform manifest by SHA-256. The existing offline verifier limits each archive and expanded layers to 64 MiB each, 16 layers and bounded metadata. Only supported regular files and directories in USTAR layers, optionally gzip-compressed, are accepted. Links, special files, ambiguous paths, Docker-only manifests and unsupported metadata fail closed. Some common distribution images exceed these limits.
- The approved old base must be the exact layer prefix of the application, including compressed descriptors and uncompressed digests. Additional layers must contain application files entirely under dedicated top-level app, workspace, srv or opt directories absent from **both** bases. Application whiteouts, system overwrites, setuid, setgid and world-writable entries are rejected. Do not strip links or rewrite inputs to force a match.
- Base runtime configurations must match after JSON compaction. The application runtime settings and compressed application layers carry over unchanged in meaning and bytes respectively. Prior history, timestamps and authorship are discarded. An application with explicit OCI base labels needs a source rebuild to refresh its provenance.
- Require the same observed distribution, release and platform. Debian and Ubuntu use deb, Alpine uses apk and RHEL uses rpm package ordering. All observed version differences must exactly match the approved, sorted upgrades in both the base comparison and the application comparison. Detected package additions, removals, ambiguous identities, reported inventory gaps and unexpected changes stop construction. The collector cannot detect arbitrary unrecorded file changes or prove ABI compatibility. Inspect vendor backports and candidate packages independently. This has no RHEL or UBI operational qualification.

## Prepare a job

A trusted controller should provision a dedicated non-root Linux account, an immutable private input directory and a separate persistent private ledger directory per tenant. Use trusted absolute paths, mode 0700 on both directories, single-link files owned by the worker in mode 0400 or 0600 and a filesystem supporting exclusive directory creation and directory sync. Mount inputs read-only. Provide no host sockets, network, registry credentials or signing secrets. Enforce quotas and a supervisor deadline externally. Three 64 MiB inputs plus one output can need 256 MiB of storage before filesystem overhead. Memory must also cover expanded inventory and JSON working sets. The CLI applies a cooperative two-minute timeout.

Pin the tenant, a dedicated Ed25519 construction authority's **raw public key** in hex and the ledger root **outside** the request. An analyst must never be able to select these parameters. Verify image provenance, redistribution rights, support and intended updates before granting construction. Authenticate the approver and record the decision separately.

| File in the input directory | Required content |
|---|---|
| original.tar | Original application archive |
| base.tar | Exact original base |
| replacement.tar | Reviewed replacement base |
| approval.json | UTF-8 scope, at most 64 KiB |
| approval.sig | Raw 64-byte Ed25519 signature over the exact approval file, including any trailing newline |

The following synthetic example shows the approval format. Supply actual platform manifest digests, tenant and UTC timestamps. Approval must be current and last at most 24 hours. List 1–128 changes in ascending ecosystem/name order, including distribution epochs and release revisions.

```json
{
  "schema": "krino.rebase/v1",
  "tenant": "demo",
  "platform": "linux/amd64",
  "original": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "base": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "replacement": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "issued": "2026-01-01T10:00:00Z",
  "expires": "2026-01-01T11:00:00Z",
  "changes": [{"name":"deb/demo-library","from":"1.0-1","to":"1.0-2"}]
}
```

## Build and inspect

```sh
umask 077
bin/krino rebase-oci --tenant "$TENANT" --authority "$PINNED_PUBLIC_HEX" \
  --input "$PRIVATE_INPUT" --output "$LEDGER/job-001"
```

Require a successful exit before reading either output. **review.json** records the held state, approval and authority fingerprints, manifest and archive digests, retained layer digests and package changes. **candidate.tar** is the new OCI archive. Both files are created read-only, mode 0400. The signed approval authenticates the request. The review is unsigned. Preserve results on trusted immutable storage and obtain separate evidence verification before relying on them.

The worker consumes an approval once per ledger by atomically creating and syncing a hidden directory named `.consumed-<approval_sha256>` before output. Concurrent attempts can compute the same bytes, but only one may write the result. Keep this directory after failure or cleanup. Never reset or redirect the ledger. A new host or alternate ledger cannot detect earlier uses by itself. Require a shared consumption record across workers. Quarantine incomplete outputs and require fresh approval after a consumed job fails.

Compare SHA-256 with the protected review, then re-inventory using the recorded candidate manifest.

```sh
sha256sum "$LEDGER/job-001/candidate.tar"
bin/krino inventory-oci --input "$LEDGER/job-001/candidate.tar" \
  --manifest "$CANDIDATE_MANIFEST" --platform "$PLATFORM" --output "$PRIVATE_RESULTS/candidate.json"
```

Compare against an independently obtained SBOM, reassess both application manifests with approved intelligence and review all new findings and coverage gaps. Exercise application behavior, restart and authorized recovery separately in isolation. Recovery can restore the original exposure. See [image qualification](image-qualification.md). No vulnerability closure follows from the package comparison.

Run `go test -race ./pkg/rebase ./cmd/krino -run 'RebaseOCI|BuildOCI|OCISame'` on Linux. The synthetic tests construct and inventory actual archive bytes, including gzip layers and a concurrent CLI replay test. They provide no evidence of application functionality or vendor support.
