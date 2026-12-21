# Scan an approved image

In the Linux evaluation, sign in as the analyst. Choose **New assessment → Scan an approved container image** or **Integrations → repository → Scan image**. A registry selection must match the approved platform manifest and any required transfer origin exactly. An inventory export, tag or report cannot grant access. The operator approves the local artifact separately.

1. Review the application, platform and manifest digest. Add other approved images or choose all staged images. In **Integrations**, select tags or repositories and choose **Scan selected images** to include registry associations. Repeated tags for one manifest share one assessment. The maximum is 32 distinct digests, 64 tag links per digest and 128 KiB per batch. Larger registry selections stay in this tab for separate batches. Confirm the offered digests, tags and engines. **Review remaining images** reads the worker policy again. No further scans start automatically. If none match, wait for running scans to finish before the operator rotates approvals. If the capture expires or the page reloads, use History to reconcile queue receipts and refresh Integrations before selecting remaining images. The queued count is a reservation, never a success count.
2. Choose Krino, Trivy, Grype or Clair in any combination. Choose **Run together** or **Run one at a time**, or **Adapt to worker capacity**. Adaptive mode checks CPU, memory, scratch space, input size and I/O pressure. Small inputs and incomplete telemetry favor one task at a time. Resource shortfalls stay visible in the queue and count as unavailable coverage in the snapshot. At least one feed approval must be current. An approval describes operator intent. The worker still checks its inputs.
3. Watch for an expiration warning within an hour of the intended start. At least one selected scanner must have a current grant through that time. The processor rechecks this limit. Late work may still encounter an expired feed. Start immediately or set a one-time delay in minutes, within the approval and registry capture lifetime. Return to this screen with the same analyst key to see the queue. Watch individual engines or cancel before saving starts. Open **Review assessment → Review risks** for findings and the existing remediation workflow. Export the assessment or normalized source from history.
4. Treat every result as partial. A disabled engine contributes no gap. A selected engine without an approved feed is unavailable. An expired feed is stale. A failed identity, parser or process check cannot contribute findings. No reported matches cannot establish absence.

**Import saved reports** remains a separate operation. The default quickstart needs no scanner software. Neither imports nor the inventory wizard launch this worker. The isolated synthetic comparison is unchanged.

### Worker diagnostics

The isolated worker checks pinned Trivy and Grype reader hashes at startup, then hashes again before use. Restart after replacing media under a fresh approval. Clair checks its pinned state, reader version, issue time, intersection with approved manifests and the local listener on port 6060. A listening service does not establish matcher readiness. An authenticated response for the selected image remains mandatory. The processor checks each returned partial run against the approved database hash, reader version and expiry. A mismatch invalidates the assessment.

After inspecting a policy, a reminder follows you across the workspace when a grant is within one hour of expiry or has expired. This uses the last observed times, without background service requests. Refresh **System health** to check changes or revocation. For a selection larger than one batch use [save and restore](registry-profiles.md#select-and-review).

## Request a fresh assessment

In **History**, choose **Review for a new scan** for a saved single-container assessment with an immutable manifest. For a running Pod export, expand its row in **Kubernetes** and choose **Review for a local scan**. A known platform and matching repository identity are required for this shortcut. To enter the digest directly, use **Scan approved images → Find by manifest digest**.

These actions only select an image. The analyst must review the current local approval, choose engines and start a new assessment. A missing or ambiguous match stops the handoff. The worker never treats an import as a transfer grant. For a registry association use **Integrations**. A local scan does not prove which image is currently running in a cluster.

## Check a saved inventory

In **History**, choose **Check saved packages** on a native OCI inventory or the original software inventory. A linked registry inventory offers the same action. The analyst session calls `GET /local/inventory-review/{job}` without downloading an image. Open **Evidence and limits → Save signed review** to retain the result privately. It includes the snapshot, research and signer hashes, package versions, prior observations and expiry. The browser checks the local evaluation signature against the session key. The signature does not establish independent qualification.

Install current signed research first. Native archive review accepts one verified inventory of at most 2,000 packages. It matches exact Python, npm and Go package versions and omits unsupported coordinates. For a signed software inventory, complete the [software review](software-assurance.md) with `software-context` and `software-watch`. In the processor’s read-only context mount supply the trusted reviewer public key as `software.pem` and its independently pinned DER SHA-256 as `software.pin` (64 lowercase hexadecimal digits and one newline). The server verifies the current decision, original subject, source hashes and capture time. Stale or missing approvals block that review.

These matches guide investigation. They never replace scanner findings or count as new scans, proof of exposure or evidence of a fix.

## Operator procedure

Use an isolated rootless Linux evaluation account with delegated cgroup v2 CPU, memory and PID limits. Keep the normal quickstart prerequisites and reserve an additional 4 GiB worker memory, two CPUs and storage for approved data. Use only reviewed, non-executable release archives. No registry pulls, arbitrary executables, container socket, production credentials or image execution. Only the processor and worker share a private Unix socket.

Provision a fresh, administrator-controlled directory outside the checkout. Keep each OCI tar as `<manifest hex>.tar`. Use a platform manifest rather than the enclosing index, with linux/amd64, linux/arm64 or linux/arm64/v8. The audit worker defaults to 64 MiB each for archive and expanded content. The separate inventory wizard and comparison CLI retain their existing limits. It rejects unsupported layouts and links. The worker requires 1–10,000 packages. Use the following policy shape in `policy.json` with actual approved values.

```json
{
  "tenant": "local",
  "expires": "<UTC RFC3339>",
  "images": [{"application":"Release lab","digest":"sha256:<64 lowercase hex>","platform":"linux/amd64"}],
  "feeds": {
    "krino":{"issued":"<UTC RFC3339>","expires":"<UTC RFC3339>","sha256":"<hex>","ecosystem":"PyPI"}
  }
}
```

Approve at most 32 distinct digests per policy. Verify upstream provenance, license, freshness, authorized scope and exact bytes independently before approving the policy SHA-256 over a trusted channel. The pin is an operator trust anchor. It cannot authenticate vendor provenance on its own. Each feed approval lasts at most 24 hours from issuance. Never reset timestamps to extend a stale source. Policy expiry must be within the next 24 hours. Omit unapproved engines. Do not use regression databases for customer assessments.

| Engine | Required read-only input under the approved directory |
|---|---|
| krino | One reviewed OSV ecosystem archive such as `PyPI.zip` or `npm.zip`, at most 64 MiB. Pin the ZIP and use the matching ecosystem name. |
| trivy | Reviewed Linux amd64 `trivy-bin` 0.77.0, `trivy/db/trivy.db` pinned in sha256 and `trivy/db/metadata.json` pinned in metadata. Use UpdatedAt as issued and expire by NextUpdate. |
| grype | Reviewed Linux amd64 `grype-bin` 0.122.1 and the approved imported v6 cache under `grype/6`. Pin vulnerability.db in sha256. The valid database build time must match issued. |
| clair | Dedicated Clair 4.9.0 and PostgreSQL with a reviewed matcher snapshot, private `clair.token`, and `clair-state.json` pinned in sha256. The operator receipt contains version, issued and manifests (array of allowed sha256 digests). Current matcher identity still needs independent verification. |

For all engines include issued, expires and sha256. The two static binary hashes are fixed in cmd/krino-audit/packages_linux.go. Use the existing reviewed acquisition procedures. The Grype file budget applies to an already imported database. All archive acquisition limits and independent approvals remain in force.

Only for Clair, provision a dedicated rootless namespace owner named `krino-eval-audit-peer` with label `io.krino.local-evaluation=v1`, network none and no published ports. Run only the authorized isolated Clair stack in that namespace. The authenticated API must listen on loopback port 6060. Leave 8765 free for the temporary verified layer server. Add `--audit-clair` on start. The default empty service check and synthetic lab cannot supply this evidence. No external URL, service token or registry credentials are accepted from a browser.

### Install scanner media offline

Use the dedicated Linux evaluation account. Keep the approved staging tree outside the checkout. Use private directories (0700), owner-only regular files (0600) and no links. Use a private temporary directory with space for the selected media plus 64 MiB. Podman storage needs the same headroom again. Inspect the policy, credential delivery channel, license, origin and image identities before approving bytes. Do not place registry pull credentials here.

```sh
umask 077
./quickstart.sh scanner-media --from-dir "$STAGED" --audit-pin "$APPROVED_PIN"
```

This reads only selected engine files and local image archives. The first pass is offline and requires no Podman service. It displays byte count, expiry, feed basis and an aggregate media fingerprint. It checks file limits, grants and pinned hashes without running an engine or unpacking an application. It cannot establish that the database is authoritative or the image actually matches its declared platform. Preserve the output privately. Independently compare the fingerprint against a trusted inspection of the approved staging tree. Use that separately approved digest for the second pass. Never take a fingerprint directly from an untrusted delivery.

```sh
./quickstart.sh scanner-media --from-dir "$STAGED" --audit-pin "$APPROVED_PIN" --install "$APPROVED_MEDIA_SHA256"
./quickstart.sh live --audit-pin "$APPROVED_PIN"
```

Only installation requires Podman. System health, Integrations and image selection report missing or oversized inputs, executable permissions, metadata and service credentials per engine. They use an access and size check. The actual scan validates content and engine results. Reopen the view after replacing media. One inaccessible scanner cannot prevent selection of an available one. Selection of an inaccessible engine alongside an available engine preserves the gap. The installer rebuilds the archive from opened file descriptors, checks the aggregate again and creates a new local volume. An existing volume stops installation. After a failed import keep the volume offline and have its owner inspect and remove it before retrying. The worker still enforces its own policy, OCI identity and runtime checks. Use **System health** to inspect feed status. Add the existing Clair or registry options when applicable. A registry-sourced image needs its separate transfer grant. Installing scanner data does not grant acquisition rights.

Stop with `./quickstart.sh stop` before replacing the volume or rotating credentials. The input volume, any dedicated external peer and private tar remain operator-managed even after uninstall. Restart with the new approved pin. A plain start from stopped leaves scanning disabled.

## Transfer an authorized package image

This optional Linux evaluation path removes the need to place a tar for each image on the worker. The operator still approves **each platform manifest**. Both policies expire within 24 hours. Keep automatic publishing and deployment off.

1. Provision an isolated test registry with a trusted TLS certificate on a rootless internal bridge. Use two identities. Give the metadata reader list and metadata permissions for the test repositories. Give the transfer identity read-only pull permissions on only the exact repositories. Do not reuse a publisher credential. Use the [reader procedure](registry-profiles.md) with the local manager and tenant `local`. Keep the reader separate from the transfer container. Neither a saved catalog export nor a shared tag grants access.
2. In the audit policy above add an `origin` object to each registry image and omit its tar. For example use `"origin":{"registry":"lab","authority":"registry.test:5443","repository":"lab/certifi"}`. Keep the application, digest, platform and approved advisory files. Review and pin these exact bytes. Local items without an origin continue to require the archive.
3. Provision a different private directory, TRANSFER, with policy.json, reader CA and private read-only pull credential. Files must be regular files, mode 0600, with no symbolic links. For Basic credentials use the exact host, username and password in the [registry credential format](registry-profiles.md). A scoped bearer token or exact-host pull secret also works. For a [pinned token service](registry-profiles.md#pinned-registry-token-service), use a separate relay identity and pin the issuer and service on both the transfer connection and its credential. On the internal bridge the token endpoint must be served by the authorized registry itself. No external issuer or additional bridge member is required. The public connection ID and host must match discovery. A transfer connection must have `catalog:false`, explicit repository names and a credential. Use matching grants for every transferred image. Replace every placeholder below.

```json
{
  "audit_pin":"<approved audit policy SHA-256 hex>",
  "expires":"<UTC RFC3339>",
  "connections":[{
    "id":"lab","tenant":"local","host":"registry.test:5443",
    "catalog":false,"repositories":["lab/certifi"],
    "credential_file":"/grant/pull.json","ca_file":"/grant/ca.pem",
    "requests_per_second":10,"page_size":10,"interval_seconds":600
  }],
  "grants":[{
    "origin":{"registry":"lab","authority":"registry.test:5443","repository":"lab/certifi"},
    "digest":"sha256:<approved manifest hex>","platform":"linux/amd64"
  }]
}
```

4. Use an empty, labeled internal network for the authorized registry and relay only. Attach the registry with its certificate's DNS alias. Keep its data volume and registry management credentials private. This profile cannot fetch cloud tokens, follow redirects to object storage or reach arbitrary internet registries. For disconnected tests use a registry inside the bridge. Use the audit volume procedure above and import the separate private volume below. Verify both pins out of band. Run from a clean checkout with a trusted commit.

```sh
set -eu
umask 077
label=io.krino.local-evaluation=v1
podman network create --internal --label "$label" krino-eval-registry-net
# Provision the approved TLS lab registry on this network before launch.
test "$(sha256sum "$TRANSFER/policy.json" | cut -d' ' -f1)" = "$TRANSFER_PIN"
tar --owner=70 --group=70 -cf "$PRIVATE/grant.tar" -C "$TRANSFER" .
podman volume create --label "$label" krino-transfer-approved
podman volume import krino-transfer-approved "$PRIVATE/grant.tar"
./quickstart.sh start --audit-pin "$APPROVED_PIN" --transfer-pin "$TRANSFER_PIN"
```

5. For an internal registry, the authorized operator can refresh the catalog with the existing manager command below. Prepare **separate** operator volume `krino-registry-reader` as above with connections.json (an array of local discovery connections), CA and metadata credentials under /reader. Only use this short-lived administrative process on the single-user test host. It has local database socket access. Never mount that socket in a relay, scanner or registry. A successful sync reports connected. If the capture expires, repeat the sync and select the current rows again.

```sh
podman run --rm --pull=never --read-only --user 70:70 --cap-drop=all \
  --security-opt=no-new-privileges --pids-limit=64 --memory=256m --cpus=1 \
  --network=krino-eval-registry-net -v krino-eval-peer:/peer:ro,z \
  -v krino-registry-reader:/reader:ro,Z --entrypoint /krino-platform \
  localhost/krino-eval-transfer:local registry-sync --config /peer/manager --input /reader/connections.json
```

6. In **Integrations** select one or several approved images or repositories, then **Scan selected images**. Review the grant scope and scanners. The queue shows acquisition, inventory and engine states, followed by analysis. Cancel in the queue. A failed transfer produces no assessment. Recheck expiry, TLS, scoped pull access, platform and size before resubmitting. Never fall back to a different tag, origin or local copy. Inspect the associated assessment and open a component, advisory and remediation task. Unknown coverage always remains open.

The relay accepts one transfer at a time over a separate Unix socket. It reads credentials and CA anew per transfer. Stop before replacing either policy or revoking the relay volume. The deadline is the earlier of 50 seconds and grant expiry. Each HTTPS request has a ten second timeout. The default archive budget is 64 MiB including headers, with at most 16 distinct layers. Config and manifest are each limited to 256 KiB. Extra descriptor fields, foreign URLs and repeated layers fail closed. The offline parser rechecks manifest, configuration, platform, layer and expanded content limits. No acquired code runs. The optional `cache_seconds` setting defaults to zero and permits up to 300 seconds for one in-memory layer up to 8 MiB. Reuse requires the same origin and credential fingerprint, a new authenticated request and the exact digest ETag. Cache hits never extend the original deadline.

### Larger images and blob storage

Before starting the optional rootless evaluation, set the following top-level field in **both** the private worker and transfer policies if needed. Recompute the worker pin, update `audit_pin` in the transfer policy and recompute the transfer pin. The administrator controls these ceilings. No console request can raise them.

```json
{"limits":{"archive_mib":96,"expanded_mib":160,"layers":24}}
```

| Limit | Omitted or zero | Hard maximum | Enforcement |
| --- | ---: | ---: | --- |
| archive_mib | 64 | 192 | Relay including headers, worker including local input |
| expanded_mib | 64 | 384 | Worker sum of decoded tar bytes including padding |
| layers | 16 | 64 | Relay and worker |

Use the smallest adequate budgets. Allow for the relay's 208 MiB temporary filesystem and the worker's 512 MiB scratch filesystem. These are ceilings within container memory limits. The relay hashes into an unlinked private file. The worker makes a separate private copy and checks every content address and layer before reconstructing the package view. Its inspector limits layers to 32,768 entries each, 65,536 combined, and 64 MiB of potential inventory payload. No layer paths are extracted to the host. Cleanup runs on failure or completion. Stop and remove interrupted evaluation containers to discard their private temporary files.

- Approve a single child digest and exact platform. To require membership in a particular index, add `"index":"sha256:<64 lowercase hex>"` inside **both** copies of `origin`. Discovery must have captured this parent. The relay checks the parent's hash and the child's unique descriptor, size, media type and platform. At most 16 index entries are supported. Other architectures get no coverage.
- OCI raw or gzip tar layers and Docker distribution schema 2 gzip layers use their original manifest bytes inside an OCI layout. Docker save archives, schema 1, foreign layers, links, sparse files, PAX extensions and zstd image layers remain unsupported. A registry listing can include images the worker must reject. A provider can reject a media type even after inventory succeeds.
- By default, no redirects are allowed. Where an operator controls the blob store, set e.g. `"blob_hosts":{"lab":["objects.lab.example:5443"]}` in the **transfer** policy only. Allow at most four exact lowercase authorities per connection. Provide TLS trust for the destination and explicitly authorize network access to it. Use a dedicated private storage origin without sensitive GET endpoints. Keep egress restricted. No wildcards, HTTP, user information, fragments or redirect chains. A single 302, 307 or 308 on an approved blob GET starts a fresh GET without credentials, cookies, registry conditional headers or referrer. Treat signed query strings as private. Discovery and manifest requests never redirect.
- Reproduce the size boundary using `KRINO_LARGE_SPOOL=1 go test -count=1 -v ./pkg/collect -run TestLargePrivateSpool` with at least 80 MiB free in the test temporary directory. Use `go test -count=1 ./pkg/registry ./pkg/collect ./internal/platform` for invalid metadata, cancellation, credential rotation, pinned parent, simulated rate limiting, redirects and storage limits.

### Optional encrypted originals

Use `--retain-originals` with `--audit-pin` to require capture before submission. Provision two labeled, operator-owned volumes. In `krino-originals-key` import a mode 0400 regular file named key containing 32 random bytes from approved key storage. In `krino-originals` import an empty directory named private, mode 0700. Both must be owned by container UID 70. Use separate private tar files, the volume import procedure above and dedicated keys per evaluation. Protect key backups separately and destroy staging copies under your retention policy. Quickstart never deletes the key, archive, grant, registry or audit input volumes. Only the local processor has the key and archive mounts.

The processor accepts one shared inventory up to 4 MiB and one validated original up to 1 MiB per reporting engine over the private socket. It verifies hashes, seals them using the existing private archive, reopens it and checks each object before submission. The filename is the SHA-256 of the exact normalized source.json bytes. The archive binds tenant local, snapshot and audit pin. Objects are ordered as shared/inventory followed by each partial engine/report in source run order, all bound to the manifest. Preserve the exported snapshot, policy and key reference for authorized replay. Run `go test ./cmd/krino-local -run TestRetainPrivateOriginals` for replay and substitution tests. There is no browser plaintext download or independent signature. Stop and rotate the private store before 32 entries. Interrupted or rejected submissions can leave unassociated archives. Reconcile by digest, never by filename alone. Protect the processor scratch tmpfs and audit key custody separately.

## Reproduction and limits

The optional certifi check uses the two hash-locked wheels from the remediation lab. Obtain reviewed local copies of certifi 2024.6.2 and 2026.11.20. Use `scripts/prepare_intelligence.py CVE-2024-39689 --github CVE-2024-39689` in approved connected staging or transfer an existing current reviewed bundle. Verify the GitHub advisory GHSA-248v-346w-9cwc, retrieval time and bundle SHA-256 independently. Set RECORDS, WHEELS, REVIEWED_SHA256 and a new private STAGED path. Run from the repository.

```sh
python3 -B scripts/audit_certifi.py "$RECORDS" "$WHEELS" "$STAGED" --records-sha256 "$REVIEWED_SHA256"
# Review the output and set APPROVED_PIN independently before use.
KRINO_CERTIFI_TEST="$STAGED" KRINO_CERTIFI_PIN="$APPROVED_PIN" go test -count=1 -v ./cmd/krino-audit
```

This constructs inert archives from actual wheel contents. The single advisory matches the older package only and identifies 2024.7.4 as a proposed fix. Neither image is started. The newer package is a comparison point, without a claim of independent closure. The disposable rootless evaluation test separately exercises the original minimist fixture and an isolated regression-only snapshot.

One active selection per image worker, up to four tasks, 120 seconds per engine, 150 seconds for the worker batch. Sequential runs share this total budget. The worker uses 512 MiB temporary storage and a 1 MiB report cap per engine. Larger reports fail closed. Cancellation stops the request and external process groups. Native decoding may finish a bounded read before stopping. The queue persists progress and prevents two active requests for the same digest within one tenant. The default is one running selection per tenant. A manager can [authorize additional workers](platform-storage.md#scanner-capacity) for different digests. Work waits for the exact approved policy and available capacity until its deadline. A processor with another policy cannot spend an attempt. A transport failure can retry once after five seconds. A processor restart can reclaim an expired 30-second lease. Both count against the two-attempt maximum. Recovery restarts the approved operation. It never appends observations to a previous attempt. A cancelled or expired claim cannot save a late result. A failed check or changed approval requires a fresh review. Cancellation of active work propagates on progress or heartbeat. Once the report job is submitted, follow it in History. After submission PostgreSQL stores the normalized snapshot with engine states, observations, report hashes, inventory hash, policy, platform and expiry. By default raw scanner bytes are transient. With retention enabled, the processor archives validated originals before submission. Failed or unavailable engines supply no vulnerability claims.

S0 remains open for verified per-engine inventories, independent retention review, signed coverage v2, private offline four-engine trials with independent ground truth, resource measurements and production registry qualification. See [the engineering handoff](s0-acceptance.md). No deployment or independent remediation closure is authorized.

### Inspect approved feeds

In the local analyst console open **System health → Image scanners**. Expand an
engine to see its worker policy, reader, issue date and database fingerprint.
Access ends at the earlier of the policy and feed expiries. The worker still
checks the actual database at execution. A current entry alone proves neither
execution nor coverage.

Set the optional `basis` on each feed in the pinned policy to `historical`
for regression snapshots, `synthetic` for fixtures or `evaluation` for an
authorized evaluation feed. The operator declares the origin. Omitted values
show as **Origin unspecified**. Updating this field changes the policy bytes
and requires a fresh approved pin. No signing key or credential belongs here.

### Automatic checks in the local evaluation

Select a single approved image and scanners, leave start delay at zero and
open **Schedule automatic checks**. Choose **Authorize schedule** to create
a rule. **Start image scan** still submits only a single request.

* Repeat a check 1, 2, 4 or 8 times at intervals of 5, 15 or 60 minutes.
  The first check follows the first interval. The final planned check must
  fall inside both the pinned policy and at least one selected scanner's
  current authorization. Actual coverage is reported for each scan.
* To reassess when a specific tag changes, start from one connected registry
  image. Choose the one-time tag trigger and the exact replacement digest.
  This requires a second approved image for the same application and
  platform. A remote replacement must match the same registry, authority,
  repository and any approved index. Keep the administrator's discovery timer
  running. Krino reads the latest capture every 15 seconds. Changes between
  captures can go unseen. There is no wildcard pull or webhook authority.
* Expand the schedule to see its state and stop future checks. Cancel already
  queued work separately. **Sent to queue** confirms submission only. Read
  the assessment and any gaps in **Scan queue and history**.

The console server sends the current analyst fingerprint over its private
socket while running. Closing a browser does not cancel schedules. A console
restart changes this fingerprint. Old schedules become inaccessible and
receive no new ticks. Their reservations count until expiry, so stop them
before restarting. A processor restart alone does not lose schedules. A
missing worker defers dispatch until its return or expiry. Missed periods
never cause a catch-up burst. An unexpected tag change, ambiguous or stale
capture, changed policy, duplicate job or exhausted queue capacity blocks
dispatch. Refresh and review before creating another schedule.

The local analyst can POST one request, seconds and count (and, for tag
changes, successor with seconds zero and count one) to
`/local/scan-rules`. GET returns the current analyst's 24 most recent rules
with active rules first. POST an empty object to `/local/scan-rules/{id}`
to stop future checks. These routes use the existing console origin, session
and intent checks. Schema 12 stores at most eight active schedules per tenant
and one per original manifest, with 128 records in total. On admission,
records over one day past their deadline are removed. The tenant audit keeps
the rule ID and dispatch associations. Ordinary worker grants, queue quotas,
source checks, evidence requirements and expiration still apply.

See [Compare retained scanner inventories](scanner-inventory-review.md) for analyst review of signed per-engine inventories and optional publisher evidence.
