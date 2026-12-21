# Refresh workloads and rehearse a disposable canary

The optional connected evaluation relay runs on a trusted Linux operator host. The authenticated analyst console and isolated processor use its private Unix socket. The default launch has no relay. The relay accepts no user-supplied destination, credential, manifest, command or patch. Read-only collection and dual-approved staging are separate capabilities. Use only sanitized, disposable evaluation environments. Never connect production.

## Prepare the operator policy

Build the operator command from the same reviewed checkout with `go build -trimpath -o krino ./cmd/krino`. Use an isolated unprivileged account. Prepare an absolute, owner-private JSON file outside the channel directory with permissions 0600. The following structure shows field names only. Replace placeholders in a private editor or through a secret manager. Do not pass tokens on command lines.

```json
{
  "seed": "<standard base64 of a unique random 32-byte Ed25519 seed>",
  "readers": [{
    "alias": "west",
    "namespace": "payments",
    "server": "https://api.example.invalid:6443",
    "ca": "<standard base64 of PEM CA file>",
    "token": "<short-lived namespace reader bearer token>",
    "controllers": true,
    "nodes": false
  }]
}
```

* Configure up to eight aliases, one namespace per alias. Repeat the server under distinct aliases to compare namespaces. Protect the seed separately from the disposable canary keys. Replace credentials and restart the operator on rotation. Retire the old socket before remounting. No ambient kubeconfig, cloud credential plugin, shared proxy, redirect or unverified certificate is used.
* Grant only `list` on Pods in the named namespace. With controllers enabled, add namespace-scoped `list` on apps/v1 Deployments, ReplicaSets, DaemonSets, StatefulSets and batch/v1 Jobs and CronJobs. Node listing requires separate cluster-wide authorization. Leave it off unless already permitted. No Secret or Pod log access is needed. API responses can contain sensitive workload data, so apply the same protections as on the cluster.
* Enforce host egress to the approved TLS endpoints only. A worker reads at most one namespace at once with a seven-second deadline, 24 pages per kind, 16 MiB total JSON, 2048 objects and the [console inventory limits](kube-inventory.md). Missing optional permissions or APIs are reported separately. Missing or incomplete Pod lists, expired credentials, repeated pagination tokens, cross-namespace data, malformed output or inconsistent list revisions fail the collection. Each resource kind is a separate read, without a cluster-wide consistency guarantee.
* The profile identity hashes the configured endpoint, namespace and CA plus the optional two UID pins below. A server URL alone cannot establish cluster identity. Use a different alias and rotate trust on reprovisioning. Keep signed observations private.

## Optional scheduled reconciliation

Ordinary readers remain manual and in memory by default. For a Linux relay, create a **separate** private archive on persistent storage outside the channel, policy and trial directories. Only the relay user may own or write it. Use a trusted parent without symlinks and a local filesystem supporting file locks, atomic rename and directory sync.

```sh
install -d -m 0700 "$HOME/.local/state/krino-reader"
```

Set top-level `archive` to its absolute path and `retain_seconds` to an integer from 300 to 604800. For each approved reader add the following fields, replacing both UIDs with values independently verified by the cluster operator.

```json
{
  "system_uid": "<UID of kube-system>",
  "namespace_uid": "<UID of payments>",
  "every_seconds": 900
}
```

Obtain these identifiers using an authorized administrator context, for example `kubectl get namespace kube-system payments -o custom-columns=NAME:.metadata.name,UID:.metadata.uid`. Grant the reader only the additional `get` verb on the two named Namespace resources using `resourceNames`. Do not grant namespace listing. The relay verifies both identities before and after each collection to detect reprovisioning and namespace replacement. The kube-system UID is a marker. Cloned cluster state can reproduce it.

* Omit `every_seconds` for manual snapshots with persistence. Otherwise use 300–86400 seconds within the retention interval. The relay checks due readers at service start and approximately every 15 seconds. It respects earlier attempts after restart. One reader runs at a time. A manual refresh can postpone a scheduled one. Policy inspection makes no cluster requests.
* The archive holds one authenticated encrypted checkpoint per alias, capped at 2 MiB each, plus one transient replacement. Budget 18 MiB plus filesystem overhead for eight readers. An exclusive lock prevents concurrent writers. AES-256-GCM keys derive from the protected relay seed with HKDF-SHA256 and a dedicated context. Store the seed separately. No API token, server or CA is part of the checkpoint.
* Expiry removes the observation on the next sweep while the relay runs. While stopped, the files remain encrypted on disk. An expired observation cannot be opened. A failed collection suppresses the previous result, keeping it only for the next comparison within the retention window. Check availability and archive permissions if the status reports storage failure. An I/O failure can leave an older checkpoint on disk. Protect against file deletion and rollback using trusted storage. Replaying an older valid file cannot be detected without an independent monotonic record.
* Unknown files, altered ciphertext and incompatible reader scopes fail startup. After changing pins, retention, scope, interval or seed, retire the old archive according to local retention policy and provision a fresh directory. Do the same after interrupted writes if unrecognized files remain. Never share it with the processor.
* Use **Find approved readers** for schedule and latest status. Choose **Open saved inventory** to review the signed historical observation without a cluster read. Fresh registry links describe the observed image and cannot establish current workload state. **Refresh running workloads** obtains a new observation. The relay compares container names and groups within Pod names across restarts, counting replacements, added or missing slots, ownership, health and image changes. An empty complete Pod list is admissible for connected readers. A missing Pod or unavailable owner cannot establish vulnerability closure. Compare both signed records when investigating drift.

## Connect the private channel

Use a fresh rootless local Podman volume and the same user namespace for the operator. This example assumes the default unprivileged Podman mappings and a trusted checkout accessible to the operator. Keep the channel directory empty except for the socket. Install the policy outside the volume in a private directory readable only by the worker. Use a short absolute channel path, since Linux limits Unix socket names. Run the mounted worker from the named volume directory with the normal processor mapping of UID and GID 70. Avoid privileged containers and world-readable socket directories.

```sh
umask 077
PIN=$(./krino integrate serve-runtime --config "$POLICY" --inspect)
test "${#PIN}" = 64 || exit 1
podman volume create --label io.krino.local-evaluation=v1 \
    --label io.krino.reader="$PIN" krino-eval-clusters
CHANNEL=$(podman volume inspect -f '{{.Mountpoint}}' krino-eval-clusters)
test -n "$CHANNEL" || exit 1
podman unshare chmod 0700 "$CHANNEL"
podman unshare chown 70:70 "$CHANNEL"
```

The worker must run with the mapped 70:70 identity, for example as a separately managed, hardened operator service. Configure its channel at a short path such as `/channel`. Grant it only that volume for its socket, the private policy file, isolated TLS connectivity and the optional canary journal. Run `krino integrate serve-runtime --config /private/reader.json --channel /channel` in that service. Keep the service in a separate mount namespace from the processor. Do not put the policy, a private key or a journal in the socket volume. The operator prints only its public key fingerprint in inspect mode. Verify this fingerprint independently. The fingerprint is a trust pin, not a password.

For a **read-only** relay, one way to build the worker image from this checkout and start it on an already authorized private network is shown below. Use an existing, administrator-restricted network with routes only to approved test API endpoints. Do not use host networking. The private operator configuration must be outside the build directory. Use the same audited binary for inspection and execution.

```sh
umask 077
CONTEXT=$(mktemp -d)
CGO_ENABLED=0 go build -trimpath -mod=readonly -o "$CONTEXT/krino" ./cmd/krino
printf '%s\n' 'FROM scratch' 'COPY krino /krino' 'USER 70:70' \
  'ENTRYPOINT ["/krino","integrate","serve-runtime"]' >"$CONTEXT/Containerfile"
podman build --network=none --pull=never -t localhost/krino-reader:local "$CONTEXT"
IMAGE=$(podman image inspect -f '{{.Id}}' localhost/krino-reader:local)
test -n "$IMAGE" || exit 1
podman secret create krino-runtime-profile "$POLICY" || exit 1
podman run --rm --name krino-runtime-reader --pull=never --read-only \
  --cap-drop=all --security-opt=no-new-privileges --pids-limit=64 --cpus=1 \
  --memory=384m --network="${PRIVATE_READER_NET:?approved private network required}" \
  --secret krino-runtime-profile,uid=70,gid=70,mode=0400 \
  -v krino-eval-clusters:/channel:rw,z,nocopy,nodev,nosuid,noexec \
  "$IMAGE" --config /run/secrets/krino-runtime-profile --channel /channel
```

Run the live launcher in a separate terminal while the reader runs. The commands use a new operator secret name. A failed create must stop installation. Stop the reader before removing or rotating its secret. Keep the volume private. The separate relay, secret and socket are not managed by the evaluation uninstall command.

```sh
./quickstart.sh live --audit-pin "$AUDIT_PIN" --cluster-pin "$PIN"
```

Start from a stopped installation. The launcher rejects an offline kit combined with a relay, nonlocal volumes and pin mismatches. It mounts the channel read-only in the processor. A relay restart after SIGKILL may require a trusted administrator to verify no process remains and retire the stale socket. Never remove the journal.

Open **Kubernetes → Refresh an approved namespace**. Find the approved readers, select one, confirm permission and refresh. Repeat to compare container identities, Pod UIDs, ownership and readiness. Signed observations and uploaded exports cannot replace each other's aliases. Open **Export evidence** for the signed snapshot. The relay signs a fresh processor challenge, configuration identity, observation time, missing kinds and redacted inventory. The processor checks the pin and challenge before matching saved registry reports. Session results clear on navigation. An inventory is not a new vulnerability assessment.

## Optional staging

Keep `canary` absent for read-only operation. To dispatch one preapproved exercise, use a **separate isolated lab**. Follow [the staging requirements](kube-rollout.md) including both detached approvals and isolation checks. Add a top-level `canary` object containing `worker` (the private rollout configuration) and `request` (the exact approved original, review, expiry and two signatures). Restrict this operator to a dedicated disposable lab. It must be in the same network namespace as the disposable loopback Kubernetes API. The relay key must differ from the three rollout keys. Keep the journal on protected persistent storage across restarts. No browser or reader credential can authorize a write. Only the preinstalled local-tenant decision can run.

Optionally bind an application health check **before** creating either approval. Add `application` to the rollout authority with these fields.

* `server` must identify a dedicated application endpoint on `https://127.0.0.1:PORT` distinct from the API endpoint.
* `certificate_sha256` pins its TLS leaf DER certificate. Configure a separate base64 PEM trust bundle in the worker's `application_ca` field.
* `baseline_sha256` and `candidate_sha256` must be distinct approved SHA-256 values for the exact expected readiness response bodies. The application endpoint must return non-sensitive, stable revision-specific content.

The worker performs a single unauthenticated GET of `/readyz` with a five-second timeout and 8192-byte response bound per observation. It requires HTTP 200, verified TLS and an exact digest before changing the workload, after candidate readiness and after recovery. A mismatched baseline prevents a write. A failed candidate check initiates recovery. A failed recovery check requires intervention. The signed receipt distinguishes these checks from controller readiness. A readiness response does not establish business transaction success or security closure.

Review the exact approved deployment and digest in **Project review → Kubernetes → Disposable canary**. Check worker status, match the decision against the independent record, read rollback risks, confirm authority and choose **Run and restore canary**. Monitor the result or use **Stop and recover**. Stopping a trial cannot retract a write already sent. Recovery rechecks controller identity before any reversal. Closing the tab stops polling but leaves the worker responsible for restoration. Review the same proposal to reconnect. Keep the signed receipt and compare it independently with the pinned recorder key. The journal contains the single-use claim and the signed receipt when available. If state is unknown, reconcile with the lab administrator before another attempt.

The analyst-only `POST /local/kube-inventory` route requires the same session, same-origin intent and explicit `authorized` confirmation as file review. Actions are `catalog` for scopes and optional schedule, `refresh` or `saved` with cluster alias and reader identity, [`ownership`](kube-changes.md) for a source claim, and `trial`, `dispatch` or `abort` with the proposal fingerprint. Dispatch and abort also require `confirm` and the matching signed decision fingerprint. Catalog and status queries cannot deploy. No grant can promote the canary.

## Development coverage

Run `go test -race ./pkg/kube ./cmd/krino-local` and `KRINO_TEST_FLEET_BROWSER=1 python3 -B -m unittest scripts.test_cluster_console`. Protocol tests use disposable loopback TLS servers and Unix sockets. Browser tests use controlled responses. Validate the complete Podman channel, cluster-specific RBAC, admission, controller behavior, recovery and application transactions on an authorized test cluster separately. Standard API compatibility does not establish distribution certification.
