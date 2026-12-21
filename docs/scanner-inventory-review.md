# Compare retained scanner inventories

In **History**, open **Compare scanner inventories** on an offline worker job. The same comparison appears under a currently mapped registry image. Only an authenticated local analyst can request it. The evaluation processor reopens its encrypted originals, verifies a signed scanner exchange, and counts exact package matches. No registry credentials, reports or package lists enter the browser. Missing or expired approvals leave the original assessment accessible and partial.

The counts compare package type, name and version, including multiplicity. They exclude location and package identity aliases. Differences can reflect scanner scope or naming. Investigate both sides before drawing a security conclusion. Missing, unavailable and failed engines have no comparison. The external producer's coverage and the local worker's partial results remain separate. The comparison does not rescan the image, change any finding, establish independent qualification or authorize a build.

## Operator setup

1. Follow [Approved image assessments](approved-images.md) with `--audit-pin` and `--retain-originals` **before** the scan. Keep the existing encrypted store and separate key available. A historical job without retention needs a fresh approved scan. Never copy the originals to the peer volume.
2. Use a current, separately controlled [coverage v2 exchange](s0-acceptance.md) for the identical single-platform container manifest, application and exact worker `captured_at` instant. Require the usual four-engine policy. Absent engines may remain missing. Sign only runs backed by the producer's actual evidence. At least one selected engine must have a complete signed run. Do not treat a shared package list as an engine's inventory.
3. The signed complete run and policy must specify `lineage` exactly as `tenant=local job=J snapshot=S link=L` with substitutions. `J` is the saved job UUID and `S` is the worker snapshot SHA-256. `L` is the exact current scan link UUID from the image history for a registry transfer. Leave it empty after the equals sign on a local scan. Use the retained report hash as `source_sha256`, the worker version and platform, the worker approval file hash as `configuration_sha256` and the engine's actual approved feed digest as `database_sha256`. Use the existing producer inventory format with the exact engine-local IDs and package counts. A policy, key or inventory supplied by an untrusted uploader is insufficient.
4. Provision the following files through the administrator-only read-only `/peer/context` volume. Hashes in filenames are lowercase SHA-256 without the `sha256:` prefix. Protect the media and its backups as confidential. Stage data first, the grant last. Do not provision private keys.

| File | Content |
| --- | --- |
| `P.coverage` | Independently approved v2 policy with SHA-256 P, up to 64 KiB |
| `P.pem` | Corresponding producer's Ed25519 PKIX public key |
| `T.snapshot`, `T.sig` | Signed snapshot with SHA-256 T, up to 4 MiB, and its 64-byte detached signature |
| `object-I` | Exact engine inventory for each signed run, SHA-256 I, up to 4 MiB |
| `J.engine.json` | Approval below, up to 4 KiB |

```json
{
  "schema": "krino.engine-grant/v1",
  "tenant": "local",
  "job": "J",
  "snapshot_sha256": "S",
  "registry_link": "L",
  "coverage_sha256": "P",
  "signed_snapshot_sha256": "T",
  "publisher_spki_sha256": "K",
  "sbom_sha256": "B"
}
```

Omit `registry_link` for local images. The last two fields are optional as a pair and apply only to registry transfers. For a publisher check, stage the independently pinned P-256 public key `K.pem` (K hashes its DER SPKI), exact platform manifest `M.manifest` up to 64 KiB (M is the selected digest), `B.cdx` up to 1 MiB (B hashes the CycloneDX container inventory), and `B.dsse` up to 4 MiB (Cosign v0.3 private-key bundle). Krino checks the signed subject and exact predicate against the manifest and inventory. It reports the publisher proof separately. This private trust check covers neither transparency logs nor the completeness of the SBOM. Removing the grant blocks future comparisons.

## Review and verification

`GET /local/engine-review/{job}` uses the analyst session. The registry link must remain current for the same job, snapshot, manifest and platform. The comparison expires at the earliest worker, signed coverage or registry deadline. Open **Evidence and limits → Save signed comparison** for the local evaluation receipt. The browser verifies the Ed25519 signature over the decoded `payload` against the session signing key. Preserve its raw key SHA-256 separately. Recheck the expiry and current registry mapping before relying on an export. The export contains hashes and matching counts, so verifying the underlying producer requires the original approved exchange and retained job.

For an operational test, compare one approved job, verify the counts against the producer inventory, then use disposable media to substitute a different report, policy, signed inventory or publisher subject. Each mismatch must block comparison. Repeat after expiring or moving the registry tag. The existing scanner results and their coverage gaps must remain unchanged.
