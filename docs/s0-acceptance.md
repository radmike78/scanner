# S0 image evidence and private accuracy trials

**Partial implementation. No workload or accuracy acceptance.** Use the
[readiness matrix](release-readiness.md#s0-image-integrity-and-private-benchmark) for status.
Keep the [17 external gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) open.

## Engineering handoff for selected-image execution

Start with the [approved local archive worker](approved-images.md). It implements console dispatch for a bounded offline subset. Discovery stays metadata-only. The separately authorized [OCI relay](approved-images.md#transfer-an-authorized-package-image) transfers approved lab manifests to the same worker. Reproduce the scoped transport regression with TestRegistryPackagePair. Verify vendor compatibility, separate signing and scanner identities, independent per-engine inventories and authenticated full coverage in the private environment. Encrypted shared inventory and partial reports alone cannot meet these gates.

Schema 10 also associates successful partial worker snapshots with explicitly requested registry rows. Verify the registry authority, capture, repository, tag, index, manifest, platform, job and snapshot. Exercise the 30-second lease timeout, wrong tenant, lost credentials, cancellation and replay rejection. An interrupted attempt cannot submit after reassignment. Recheck independent scope after restart or key rotation. The analyst-facing request journal is separate from the saved assessment. A link records the exact request and snapshot hashes. It carries no producer signature.

The [registry association](registry-profiles.md#follow-a-finding) is a post-processing decision on an imported report. It confers no scanner authorization. Retain it as historical context only. The private lab must independently bind its own subject, platform, feed and inventory evidence. A working review link cannot satisfy any scanner accuracy or remediation closure criterion.

The [registry reader](registry-profiles.md) resolves metadata. The new job profile schedules saved report decoders. A live worker must independently verify tenancy, current pull authorization, platform, layers, engine/feed identities and signed coverage before any live claim. Never promote a metadata capture or profiled import to an S0 result.

The [current registry and profile contract](architecture.md#registry-to-workload) distinguishes operator scope from the four-engine acceptance lab. [CLI scanner selection](unified-reporting.md#select-expected-scanners) applies only to saved input. Keep the existing four-engine acceptance policy, private evidence requirements and authorization checks intact.

Before claiming independent closure, compare `pkg/report/import_vendor.go` with `imageClaims` in `internal/automation/image_assessment_linux.go`. Imported observations can lack the required package scope and explicit disposition. A fixed version offered by a vendor is a proposal. Do not synthesize an installed fix from it. Require independent, replayable affected, fixed and restored observations, per-engine inventories and complete application and control evidence on the exact platform. Validate disagreements, missing scope, stale databases and a failing candidate with an independent reviewer.


**S0 remains open.** This environment permits defensive report processing.
General-purpose vulnerability discovery on user-selected real workloads is
outside the work performed here. The limitation does not establish a defect
in Clair or a limitation of the Go architecture. A maintainer and authorized
security engineering team own live integration and acceptance. Keep the
fixed comparison and offline importer separate.

| Existing boundary | Current behavior | Human engineering or acceptance still required |
|---|---|---|
| `cmd/krino/oci_inventory.go` → `inventoryOCI`, `pkg/collect/offline.go` → `OfflineInventory`, `directory_linux.go` → `OfflineDirectory` | Bounded offline image identity and package inventory for supported inputs | Establish an approved, isolated workload handling path with immutable platform identity, tenant ownership and retention limits. An inventory receipt is insufficient. |
| `cmd/krino-eval/workspace.js` → `inspectLayout`, `cmd/krino-local/intake.go` → `prepare` and `submission.project`, `pkg/report/oci_inventory.go` → `InventorySnapshot` | The browser layout path sends a reduced posture projection. Archive intake persists a reduced inventory. Neither queues four live CVE engines. | Review data residency, explicit authorization, actual job progress, cancellation, engine-specific failure states and retrieval of original evidence. Preserve the no-socket control plane. |
| `cmd/krino-compare/main.go` → `run`, `sample.verify`, `target.compare` | Restricted comparison of two pinned inert fixtures with Krino, Trivy, Grype and Clair. Its lab advisory and measured intervals apply only to that test. | Keep fixture restrictions intact. A separate reviewed worker implementation and current, approved scanner databases are missing for selected images. |
| `internal/evidencebatch/batch.go` → `Task`, `Key`, `Batch.Run`, `Result` | Offline scheduling, budget reservations, deadlines, cancellation, progress and validation hooks | Verify enforced process and service limits, tenant boundaries, independent engine inventories, current source identities, cache invalidation and failure containment in the lab. |
| `pkg/report/producer.go` → `ProduceImageCoverage`, `internal/evidencebatch/archive_linux.go` → `OpenArchive`, `Original`, `Finish` | Verifies and retains supplied evidence under existing trust policy | Independent reviewers must bind originals to observed executions and verify key separation, freshness, archival confidentiality and recovery. File imports never issue this evidence. |
| `pkg/report/import.go` → `ImportResults`, `pkg/report/intelligence.go` → `investigate`, `internal/console/app.js` | Normalization, findings, coverage, disagreements, prioritization and review of imported claims | Validate the full selected-image workflow against independently adjudicated outcomes, including cases where engines disagree. |

**Administrator prerequisites.** Use a dedicated private Linux lab with rootless
Podman, cgroup v2 accounting, restricted non-root workers, read-only inputs,
bounded scratch, separate worker and reviewer identities, trusted time,
independent signing keys and a private encrypted evidence store. Provide an
isolated Clair service and PostgreSQL with scoped credentials. Approve each
engine build, feed license, authenticated signature or digest, update policy,
expiration and rollback floor. Use no public CI for customer evidence, registry
credentials or restricted feeds. Keep workloads inert and deny unnecessary
network access. Reserve capacity for all workers and both services together.

**Release evidence.** The administrator must retain authorized affected and
fixed manifest/platform pairs, independent package and vendor-backport truth,
original per-engine outputs, inventories, feed identity, measured overlap,
resource totals including services, and sequential, parallel, cold and warm
observations. Require rejection of mismatched identities, stale or tampered
data, invalid cache hits, cross-tenant access and expired authorization.
Exercise missing engines, cancellation, exhaustion and service interruption.
Confirm the UI and exports never turn partial coverage into a clean assessment.
Have a reviewer outside the execution team adjudicate precision, recall,
false positives, false negatives and omitted inventory using the existing
`scripts/scanner_benchmark.py` contract. Missing artifacts, unreviewed truth
or synthetic-only evidence leave this gate open.

## Inventory a small archive

Start `./quickstart.sh`, sign in as analyst at [localhost](http://localhost:8080)
and choose **Start assessment → Containers and registries → Comprehensive →
Inventory a small OCI archive**. Choose an authorized, sanitized Linux image,
supply its application, capture time and separately trusted **platform manifest**
digest (`sha256:` plus 64 lowercase hex digits). Choose exactly `linux/amd64`,
`linux/arm64` or `linux/arm64/v8`. Check the scope and identity before submitting.

The local service receives the archive, verifies and inventories it at admission,
then queues the reduced assessment. A rejected archive creates no job.
Cancellation applies to queued or running jobs. Open **Review results** to
filter package coordinates and inspect gaps. Review the default-user check
and export JSON for the package digest and list. The database retains only
the reduced snapshot and assessment records. Package names can still be
sensitive. Do not submit confidential images to the evaluation instance.

- Supply a single-manifest OCI layout in an uncompressed USTAR archive.
  Use regular files for `oci-layout`, `index.json` and referenced SHA-256 blobs
  only. An optional untagged Docker manifest must match. Use the strict
  descriptor subset, at most 256 KiB per JSON metadata object, and 1–16
  plain or gzip OCI tar layers. The reader checks the manifest, configuration,
  selected platform, compressed layer digests, expanded diff IDs and overlay
  removals. No nested indexes, extra blobs, PAX extensions, links, special
  files, path traversal, registry access, host mounts or workload execution.
  Many general-purpose image exports fall outside this restricted subset.
- Evaluation bounds are 4 MiB for the input and 4 MiB for all expanded
  layers together, with up to 2,000 package coordinates. The standalone
  inventory path allows 64 MiB each for input and expanded bytes and
  a 16 MiB private output. Use a new output path.

  ```sh
  krino inventory-oci --input image.tar --manifest "$TRUSTED_MANIFEST" \
    --platform linux/amd64 --output inventory.json
  ```

- Review collector gaps and unsupported ecosystems. Recognized coordinates
  include deb, rpm, apk, Python, npm and Go when applicable records exist.
  Inventory and posture are the only observations on this path. Empty or
  incomplete inventory is inconclusive. The four CVE engines are unavailable
  for selected images. The fixed comparison below remains separate.

## Inventory a Linux OCI directory

Use the standalone Linux CLI when the image is already in an authorized
local OCI layout. Select the **platform manifest** digest obtained through a
trusted channel, including the `sha256:` prefix. A tag, config digest or
multi-platform index digest cannot select the workload.

```sh
umask 077
krino inventory-oci --layout "$OCI_DIRECTORY" --manifest "$TRUSTED_MANIFEST" \
  --platform linux/arm64 --output inventory.json
```

The directory must contain `oci-layout`, `index.json` and `blobs/sha256`.
Choose one direct image descriptor in an OCI 1.0 index of up to 256
entries. Only that manifest, its config and its layers are read. Its
config must match the chosen platform and descriptor platform if supplied.
Ambiguous pins, missing or changed blobs and symbolic links on the selected
path fail. The existing strict layer, digest and size checks apply. Use
trusted parent directories. The selected files together and expanded layers
each have a 64 MiB limit. Use either `--layout` or `--input`.

Review the private JSON for gaps. A partial inventory can leave a file and
return a nonzero exit. No application process starts and no registry
or CVE engine is contacted. The browser directory flow below continues to
keep raw files on the client.

## Check a local image

Start the existing rootless evaluation with `./quickstart.sh`. Sign in as
analyst at [localhost](http://localhost:8080). Choose **Start assessment →
Containers and registries → Comprehensive → Check a local OCI image**.
Use a sanitized, authorized OCI image layout directory. Obtain the trusted
platform **manifest** digest separately from the image publisher. Supply
the application, digest including `sha256:` and capture time. In the first selector choose both `oci-layout` and `index.json`. In the second, select the manifest, config and all referenced layer files from `blobs/sha256`. You can select all files inside that folder. Review
the coverage and start. Cancel during blob verification or cancel a queued
or running job in Progress. Open **Review results → Review best practices**
to inspect the default-user decision and corrective guidance.

- This path needs a browser with multi-file selection and Web Crypto on localhost.
  The browser selects exactly one pinned descriptor in the top-level OCI
  1.0 index, checks its SHA-256, reads Linux OS, architecture and optional
  variant, checks any descriptor platform and checks config and layer sizes
  and hashes. Use an image manifest directly in the index. Nested indexes,
  registry URLs, Docker archives, foreign layers and empty images are unsupported.
  Limit selection to 2,048 files, metadata to 1 MiB per JSON blob, layers
  to 128 at 128 MiB each and total checked bytes to 1 GiB.
- No layer extraction, code execution, registry credentials or runtime
  socket. Compressed layer hashes cover compressed bytes. No decompressed
  inventory or signature verification. Use trusted layouts only. A digest
  alone establishes neither publisher identity nor completeness.
- The application receives a digest, platform, config digest and default-user
  classification alongside the normal operator fields. Raw directory contents
  stay in the browser. Only the projected posture and manifest/platform
  identity are retained. Treat browser observations as **imported**. The API
  cannot vouch for client-side verification. Named users require review.
  Missing evidence is inconclusive. CVE engines are unavailable, there are
  four gaps and advisory freshness is unknown. No clean or impact claim.
- For existing scanner observations choose **Import scanner results**.
  Examine individual observations, disagreements and coverage in the report.
  The [fixed comparison](clair-evaluation.md#parallel-image-comparison)
  remains separate. Its external process/request overlap, native match
  interval, CPU delta and lifetime RSS maxima describe this fixture only.
  CPU and memory exclude the separate Clair and PostgreSQL services.
  A zero four-way interval fails the comparison. Never add process peaks or count
  shared fictional feed results as independent accuracy evidence.

## Authenticated image coverage

The existing verified reporting path accepts an opt-in
`krino.coverage/v2` policy for image-only portfolios. Protect the policy
independently and authenticate producer identity before use. Keep the
usual key fingerprint, validity, capture age and asset fields. Each asset
ID is its platform manifest digest with `sha256:` prefix. Require exactly
krino, trivy, grype and clair. Each expected engine includes its version,
feed, lineage and an `image` object. Supply the same object in the signed
snapshot run. Use these fields.

| Field | Requirement |
|---|---|
| manifest, platform | Same approved asset ID and Linux OS/architecture[/variant] across the four engines |
| inventory_sha256, package_count | Per-engine independently expected inventory digest and positive package count |
| configuration_sha256, database_sha256 | Actual settings and advisory snapshot digests, separate from product version |
| database_issued_at, database_expires_at | RFC 3339 interval covering the entire policy validity |

Provide `source_sha256` for every completed or observation-bearing run.
Keep the original bytes private. The signed projection and policy bind
claims to input hashes. Independent review must still check original
bytes, completeness, scanner execution and feed authenticity.
An empty observation list without the required identity evidence cannot
pass v2 verification. A missing run is a gap. Legacy v1 policies remain
available for existing workflows and cannot authenticate these image
extensions. The local layout workflow produces no signed v2 claim.

```sh
krino report --snapshot snapshot.json --snapshot-signature snapshot.sig \
  --snapshot-key producer.pem --coverage-policy protected.json --format json
```

Trusted producers can use [SignImageCoverage](../pkg/report/coverage_sign.go)
with exact snapshot bytes, independent policy, a dedicated Ed25519 signer
and a tenant-authorized reader for original reports and inventory objects.
The producer must validate each normalization against the matching original
and check feed provenance first. The library validates scope and time, checks
object digests by streaming up to 128 MiB each and 2 GiB total, and signs
the original snapshot bytes. It refuses empty evidence sets and retains
coverage gaps. It supplies no key, storage service or public signing route.
The snapshot consumer still requires its own trusted policy and key.

## Retain and recheck original evidence

The Linux CLI can keep original reports and inventories for **one signed
coverage v2 snapshot**. This is an offline administrative operation. It
does not generate a scanner claim. The external operator must validate
producer identity and independently approve the policy, tenant and data
collection. Use a different account or isolated volume and key per tenant.
A tenant label provides cryptographic binding, not access control.

1. Keep the signed snapshot, detached signature, producer public key and
   exact policy bytes. Obtain the original report and inventory bytes for
   each represented engine. Put them in a dedicated private directory
   named by `ORIGINALS`. Name each file by its lowercase SHA-256 without
   a prefix or extension. Use regular files with a single link owned by
   the operator, mode 0400 or 0600. No confidential data in public CI.
2. Provision a separate random 32-byte **binary** AES key from the tenant's
   secret manager, in a private file named by `ARCHIVE_KEY_FILE`. Use the
   same file rules and protect the parent path. Keep keys separate from
   archives, signing identities and cache keys. Set `TENANT_ID` from
   trusted operator configuration. Use owner-only directories (0700) on
   encrypted local storage with hard-link support. Ensure sufficient space
   for the originals and a second encrypted copy.
3. In Bash, capture to a new name and verify again without the input directory.

   ```bash
   umask 077
   mkdir -m 700 retained recovered
   args=(--snapshot snapshot.json --snapshot-signature snapshot.sig
         --snapshot-key producer.pem --coverage-policy protected.json
         --evidence-archive retained/assessment.enc
         --evidence-key "$ARCHIVE_KEY_FILE" --evidence-tenant "$TENANT_ID")
   krino report "${args[@]}" --retain-from "$ORIGINALS" > capture.json
   krino report "${args[@]}" > replay.json
   ```

   Check exit status for each command. JSON records
   `snapshot_authentication.originals_verified` only after verification
   of the referenced bytes. Every expected engine still contributes to the
   coverage denominator. An authenticated partial run can retain originals
   and produce a report with a nonzero exit. Missing or altered objects,
   archive corruption, incorrect bindings and expired policies prevent
   verified output. An archive cannot prove inventory completeness or
   the semantic accuracy of an engine's observations.
4. For authorized inspection, select a single signed `source_sha256` or
   `inventory_sha256` as `OBJECT_SHA256` and recover a **new** private file.
   The entire archive is checked before publication. Do not execute or
   render raw content as trusted markup.

   ```bash
   krino report "${args[@]}" --restore-original "recovered/$OBJECT_SHA256" > review.json
   ```

   Recovery requires unfiltered JSON replay under the original valid
   policy. Never extend validity to recover stale evidence. Keep independent
   backups of signed inputs and originals for long-term retention. Follow
   organizational key escrow and deletion procedures. A crash may leave
   private staging files, including plaintext during explicit recovery.
   Inspect and remove abandoned staging files under administrator control.

The archive derives a per-capture key with HKDF-SHA256, a random salt,
tenant, snapshot hash and policy hash. AES-256-GCM authenticates 64 KiB
chunks with fresh random nonces, object identity, order and length.
The maximum is 128 MiB per original and 2 GiB total. Capture and replay
are separate from the short-lived execution cache. Platform-managed
retention, live worker handoff and independent security review remain open.

## Private benchmark procedure

The offline scorer validates submitted observations. It does not collect
them, launch scanners, authenticate signers or grant acceptance. No external
corpus, scanner accuracy or trial measurements are bundled.

1. The lab administrator provides a disposable isolated Linux lab, approved
   registry mirror, non-root workers, isolated Clair and PostgreSQL, cgroup v2
   accounting, monotonic clocks, private encrypted storage and approved
   current, signed feed snapshots. Include all services in resource accounting.
   Require scoped, short-lived read credentials, reviewed scanner versions
   and licenses for images, dependencies and advisories. No public ingress,
   host runtime socket, workload execution, exploits or protected data in CI.
2. Independent distribution and application reviewers seal the expected
   decisions **before** seeing results. Require vendor advisory and package
   build provenance, installed file/package records, supported versions and
   explicit evidence for vendor backports. Pair affected and fixed builds,
   including backports, for each approved distribution, architecture and
   application ecosystem. Record exclusions, aliases and unsupported cases.
   Cover the supported Linux matrix, language runtimes and distroless images.
   Retain separate signed manifests of the expected corpus and test budgets.
   Shared feeds and engine votes cannot adjudicate an outcome.
3. A separate authorized operator provides private measured records. Retain
   original scanner output, independent inventories, feed identity and
   expiry, settings, image identity and replayable reconciliation inputs.
   Randomize order within matched trials. Reset caches for cold runs and
   prefill equivalent caches for warm runs. Retain all attempts including
   failures. Record isolated failure and cancellation drills. A partial
   result, missing inventory, failed trial, stale feed or unexpected label
   blocks a complete trial set. Investigate separately and retain the attempt.
4. Verify the signatures, independent roles and raw evidence against the
   lab trust store. Obtain both raw file SHA-256 pins **out of band** from
   those verified manifests. Never derive trusted pins from untrusted input.
   Use private owner-only regular files (maximum 32 MiB each) in an empty
   restricted directory outside the checkout. Under it provide an owner-only
   `evidence` directory (0700). Each original report, normalized inventory,
   telemetry record, adjudication decision and interruption record must be
   a separate nonempty file named by its lowercase SHA-256. Use direct files
   with mode 0400 or 0600, same owner, no links. Store inventory bytes as
   the exact compact JSON of sorted package IDs described below, without a
   trailing newline. Keep the full raw inventories separately for reviewers.
   The scorer verifies bytes in 64 KiB chunks before emitting scores, up to
   128 MiB per file and 2 GiB of unique objects. Split larger campaigns into
   independently pinned complete pairs. On Linux with Python 3.12 run

   ```sh
   umask 077
   python3 -IB /path/to/scanner/scripts/scanner_benchmark.py \
     truth.json "$TRUSTED_TRUTH_SHA256" trials.json "$TRUSTED_RUNS_SHA256" \
     ./evidence > scores.json
   ```

5. The performance and detection reviewers independently check trace
   bindings, failures and cache resets, sign the measured results against
   preregistered thresholds, and check all required strata. A successful
   exit means structurally scoreable. It cannot establish corpus coverage,
   provenance, authorization or approval. Quarantine rejected submissions.
   Never upload private measurements or customer identifiers to public CI.

## Input contract v1

Use the executable [example and negative cases](../scripts/test_scanner_benchmark.py)
for field names. They use fictional data solely to test the scorer. SHA-256
values are 64 lowercase hex characters without prefixes. In the following
definitions H is SHA-256 of Python's UTF-8 encoded
`json.dumps(value, sort_keys=True, separators=(",", ":"))` output using
the default ASCII escaping. Use integer counters and UTC Unix seconds.

- **Truth** has schema `krino.benchmark-truth/v1`, adjudicator ID, repeats
  (2–100), engines and cases. Each of krino, trivy, grype and clair has an
  identity object containing version, feed digest, configuration digest,
  issued and expires. Each case has a unique image manifest digest, pair ID,
  platform, distribution, ecosystem, independent package IDs and labels
  keyed by adjudicated advisory/component ID. Each label has a package ID,
  state (affected, fixed or backport) and decision record digest. Use a
  stable label across both members of each pair.
- **Runs** has schema `krino.benchmark-runs/v1`, distinct operator ID,
  truth H(reference object), trials and interruptions. Each image and
  zero-based repeat needs serial-cold, serial-warm, parallel-cold and
  parallel-warm cells. Supply image, platform, cell, repeat, finished,
  unique telemetry record digest and engines. Record elapsed_ns, aggregate
  cpu_ns, concurrently measured peak_bytes, storage_bytes high-water usage
  and network_bytes transferred across the lab boundary. Keep the same
  measurement scope and document shared service costs.
- Each engine entry supplies status, image, platform, exact identity object,
  packages, hits (positive label IDs), inventory H(sorted package IDs),
  report digest, cached boolean, binding H([image, platform, engine name,
  identity object, inventory digest]), and start_ns and stop_ns relative to
  the common trial start. Bind each normalized observation to its original
  report in the sealed evidence. All four cold parallel execution windows
  must intersect. Cache lookup time cannot prove scanner overlap.
- Record failed and cancelled interruption entries with corresponding status,
  engine, image, evidence digest, recovery_ns, published_complete false and
  cache_written false. Retain recovery and isolation logs privately.
- Accuracy counts each image once per cell. Precision is TP/(TP+FP), recall
  is TP/(TP+FN). Zero denominators yield null. Unseen affected packages
  contribute FN. Missing negative packages are unknown. Backport credit
  requires inventory presence and no positive for the adjudicated label.
  Inventory completeness measures reference package coverage. Union counts
  each positive label once and is a baseline only. Review vendor rationale
  separately before attributing correct backport recognition. Repeats
  measure performance and detect inconsistent inventories or classifications.

## Produce an approved image snapshot

The Linux operator command `krino attest-images` converts an approved
`krino.results/v1` exchange into a signed snapshot. It runs offline on an
isolated signing host. It cannot establish whether a scanner executed.
Never expose it as a service or place producer keys on the dashboard.

1. Independently verify the original reports, per-engine inventories, settings,
   image platform and feed vendor signatures, permitted use and freshness.
   Prepare the coverage v2 policy above for that specific acquisition.
   The reviewer and producer need separate Ed25519 keys.
2. In a private 0700 directory put `results.json`, `policy.json` and the
   exact reviewed objects named by lowercase SHA-256. Include the raw JSON
   bytes of each embedded report, the corresponding inventory (a JSON array
   using the existing component fields), redacted scanner configuration
   bytes and the approved database snapshot bytes. Files must be owned by
   the operator with one link and mode 0400 or 0600. Indexes and settings
   are limited to 4 MiB each, as are results and policy. Databases may
   be up to 2 GiB each. The combined settings, database and inventory
   read budget is 8 GiB. Existing report size limits still apply.
3. The reviewer signs the exact policy bytes into `policy.sig` and signs
   the following three UTF-8 lines into `results.sig`, including the final
   LF. Substitute lowercase SHA-256 hex digests of the exact files. Both
   signatures are raw 64-byte Ed25519 values.

   ```text
   krino.image-review/v1
   <policy.json digest>
   <results.json digest>
   ```

4. The producer provisions a trusted reviewer public key in canonical
   PKIX PEM format and its own separate 32-byte random binary seed under
   a different private directory. Keep the private seed outside the data
   exchange. Use fresh output paths.

   ```sh
   umask 077
   krino attest-images --input "$APPROVED_DIR" --reviewer "$REVIEWER_PEM" \
     --seed "$PRODUCER_SEED_FILE" --output snapshot.json
   krino report --snapshot snapshot.json --snapshot-signature snapshot.json.sig \
     --coverage-policy "$APPROVED_DIR/policy.json" --snapshot-key "$PRODUCER_PEM"
   ```

Only accept the pair after both files are successfully produced and verified.
Trivy must provide its package lists and Clair must identify all mapped
packages. Grype and native evidence rely on separately approved inventories
for packages without observations. The producer re-normalizes each report
against its own inventory and checks the binding against the exchange.
Gaps survive signing. Preserve the review materials for independent checks.
No current feed acquisition, live execution or scanner accuracy is implied.
