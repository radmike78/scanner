# Scan an approved offline image

In the Linux evaluation, sign in as the analyst. Choose **New assessment → Scan an approved container image** or **Integrations → repository → Scan image**. A registry selection must match the staged platform manifest exactly. An inventory export, tag or report cannot grant access. The operator approves the local artifact separately.

1. Review the application, platform and manifest digest. Add other approved images or choose all staged images. In **Integrations**, select tags or repositories and choose **Scan selected images** to include registry associations. Repeated tags for one manifest share one assessment. The maximum is 32 distinct digests, 64 tag links per digest and 128 KiB per batch. Narrow larger selections. The entire batch must be admissible.
2. Choose Krino, Trivy, Grype or Clair in any combination. Choose **Run together** or **Run one at a time**, or **Adapt to worker capacity**. Adaptive mode checks CPU, memory, scratch space, input size and I/O pressure. Small inputs and incomplete telemetry favor one task at a time. Resource shortfalls stay visible in the queue and count as unavailable coverage in the snapshot. At least one feed approval must be current. An approval describes operator intent. The worker still checks its inputs.
3. Start immediately or set a one-time delay in minutes, within the approval and registry capture lifetime. Return to this screen with the same analyst key to see the queue. Watch individual engines or cancel before saving starts. Open **Review assessment → Review risks** for findings and the existing remediation workflow. Export the assessment or normalized source from history.
4. Treat every result as partial. A disabled engine contributes no gap. A selected engine without an approved feed is unavailable. An expired feed is stale. A failed identity, parser or process check cannot contribute findings. No reported matches cannot establish absence.

**Import saved reports** remains a separate operation. The default quickstart needs no scanner software. Neither imports nor the inventory wizard launch this worker. The isolated synthetic comparison is unchanged.

## Operator procedure

Use an isolated rootless Linux evaluation account with delegated cgroup v2 CPU, memory and PID limits. Keep the normal quickstart prerequisites and reserve an additional 4 GiB worker memory, two CPUs and storage for approved data. Use only reviewed, non-executable release archives. No registry pulls, arbitrary executables, container socket, production credentials or image execution. Only the processor and worker share a private Unix socket.

Provision a fresh, administrator-controlled directory outside the checkout. Keep each OCI tar as `<manifest hex>.tar`. Use a platform manifest rather than the enclosing index, with linux/amd64, linux/arm64 or linux/arm64/v8. The existing strict offline reader limits archive and expanded content to 64 MiB each. It rejects unsupported layouts and links. The worker requires 1–10,000 packages. Use the following policy shape in `policy.json` with actual approved values.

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

Use a fresh named input volume with only the files above. Set private directory permissions, owner-only data permissions and executable permissions for approved binaries only. Never import unreviewed archives into this volume. Do not allow concurrent writers.

```sh
set -eu
umask 077
test "$(sha256sum "$STAGED/policy.json" | cut -d' ' -f1)" = "$APPROVED_PIN"
tar --owner=70 --group=70 -cf "$PRIVATE/inputs.tar" -C "$STAGED" .
podman volume create --label io.krino.local-evaluation=v1 krino-audit-approved
podman volume import krino-audit-approved "$PRIVATE/inputs.tar"
./quickstart.sh start --audit-pin "$APPROVED_PIN"
```

Stop with `./quickstart.sh stop` before replacing the volume or rotating credentials. The input volume, any dedicated external peer and private tar remain operator-managed even after uninstall. Restart with the new approved pin. A plain start from stopped leaves scanning disabled.

## Reproduction and limits

The optional certifi check uses the two hash-locked wheels from the remediation lab. Obtain reviewed local copies of certifi 2024.6.2 and 2026.11.20. Use `scripts/prepare_intelligence.py CVE-2024-39689 --github CVE-2024-39689` in approved connected staging or transfer an existing current reviewed bundle. Verify the GitHub advisory GHSA-248v-346w-9cwc, retrieval time and bundle SHA-256 independently. Set RECORDS, WHEELS, REVIEWED_SHA256 and a new private STAGED path. Run from the repository.

```sh
python3 -B scripts/audit_certifi.py "$RECORDS" "$WHEELS" "$STAGED" --records-sha256 "$REVIEWED_SHA256"
# Review the output and set APPROVED_PIN independently before use.
KRINO_CERTIFI_TEST="$STAGED" KRINO_CERTIFI_PIN="$APPROVED_PIN" go test -count=1 -v ./cmd/krino-audit
```

This constructs inert archives from actual wheel contents. The single advisory matches the older package only and identifies 2024.7.4 as a proposed fix. Neither image is started. The newer package is a comparison point, without a claim of independent closure. The disposable rootless evaluation test separately exercises the original minimist fixture and an isolated regression-only snapshot.

One active selection per evaluation, up to four tasks, 120 seconds per engine, 150 seconds for the worker batch. Sequential runs share this total budget. The worker uses 512 MiB temporary storage and a 1 MiB report cap per engine. Larger reports fail closed. Cancellation stops the request and external process groups. Native decoding may finish a bounded read before stopping. Schema 10 persists progress and accepts one active digest per tenant at a time. A transport failure can retry once after five seconds. A processor restart can reclaim an expired 30-second lease. Both count against the two-attempt maximum. Recovery restarts the approved operation. It never appends observations to a previous attempt. A cancelled or expired claim cannot save a late result. A failed check or changed approval requires a fresh review. Cancellation of active work propagates on progress or heartbeat. Once the report job is submitted, follow it in History. After submission PostgreSQL stores the normalized snapshot with engine states, observations, report hashes, inventory hash, policy, platform and expiry. Raw scanner bytes are transient. Failed or unavailable engines supply no vulnerability claims.

S0 remains open for verified per-engine inventories, encrypted original evidence retention on this path, signed coverage v2, private offline four-engine trials with independent ground truth, resource measurements and approved registry acquisition. See [the engineering handoff](s0-acceptance.md). No deployment or independent remediation closure is authorized.
