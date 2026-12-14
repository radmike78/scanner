# The Krino operator

API: [`pkg/apis/krino/v1alpha1`](../pkg/apis/krino/v1alpha1) · manifests:
[`deploy/`](../deploy) · decisions: [`pkg/operator`](../pkg/operator)

> Namespace-local inventory and exception reconciliation are implemented.
> The signed inventory handoff below is optional. Other resource controllers,
> live scanner scheduling and cluster acceptance remain open. The resource
> descriptions and installation examples below describe the intended deployment.
> No image is published.

```
kubectl apply -k deploy/                                 # default: nothing privileged
# Each of these is a separate decision for an administrator:
kubectl apply -k deploy/grants/agent-linux               # runtime sensor (host PID, eBPF caps)
oc apply -f deploy/grants/openshift-scc/scc.yaml         # OpenShift: the SCC that sensor needs
kubectl apply -k deploy/grants/agent-windows             # Windows sensor (SYSTEM on Windows nodes)
# private images: bind deploy/grants/pull-secrets per namespace
```

## Six kinds, one per thing an operator does

| Kind | Scope | What it is |
| --- | --- | --- |
| `Scan` | namespaced | One inventory-and-triage run. Status carries the estate, the counts, the coverage and the data freshness. |
| `ScanSchedule` | namespaced | The same thing on a cron. |
| `Policy` | cluster | How findings are ranked and what may be silenced. Reviewable and diffable, like any other policy. |
| `Agent` | cluster | The runtime sensor: mode, learn window, resource ceiling, which platforms. |
| `FixTest` | namespaced | Build the fixed image, run it unprivileged, report what happened. |
| `Exception` | namespaced | An accepted risk, with an owner, a justification and a required expiry. |

`kubectl get scans` leads with **act-now** and **coverage**, never a total
finding count. A four-digit number in the first column is how people learn to
stop looking.

```
NAME              ACT NOW   COVERAGE   PHASE       AGE
nightly-28471     6         34/44      Completed   22m
```

## What the operator decides

The controller wiring is mechanical. The judgement is in
[`pkg/operator`](../pkg/operator), tested without a cluster:

- **VM support follows the cluster.** The operator checks whether a VM API is
  served. Where it is not, no VM components are installed, no VM permissions are
  requested, and a VM target in a `Scan` is *skipped with a stated reason* —
  not silently dropped, and not a scan failure. A customer running only
  containers never sees the word "VM".
- **Enforce mode is refused until a baseline exists.** An `Agent` set to
  `enforce` three days after install stays in learn and says why. Two weeks of
  baselining before the first alert is the design; making it a code rule rather
  than a README suggestion is what keeps it true.
- **Exceptions expire on their own.** Expired means it silences nothing and its
  findings return to the queue without anyone remembering to look. `expiring`
  is a separate state so the review lands before the silence lapses.
- **Gating is on action, not severity.** `failOn: actNow` fails a pipeline only
  on findings that survived prioritization. That is the difference between a
  gate teams keep and one they disable in week three.
- **Coverage gaps travel with the results.** Lossy agent windows, learning
  agents and Windows nodes without a sensor all land in
  `status.coverage.gaps`, next to the numbers they weaken.

## Registry credentials in a cluster

Scan Jobs use the `imagePullSecrets` the scanned workload already names — the
operator mounts that Secret into the Job and passes it as `--pull-secret`, so
private registries work without a second credential store and without anyone
copying a password into this tool's own configuration. A registry with an
internal CA is configured once on the `Scan` and mounted the same way.

## RBAC, and what it deliberately does not ask for

Read-only across pods, nodes, services, ingresses, routes and the workload
controllers; create and delete Jobs **only in its own namespace** (Job
creation anywhere else would let it run as any ServiceAccount there); full
access only to its own CRDs. Scan Jobs run as a ServiceAccount with no
permissions and no API token.

**No secret access by default.** Reading the pull secrets of private images is a
grant an administrator binds per namespace, from `deploy/grants/pull-secrets`.
There is deliberately no cluster-wide version.

**The operator cannot grant itself anything.** It holds no permission over
roles, bindings or SecurityContextConstraints. On OpenShift, the SCC the agent
needs is in `deploy/grants/openshift-scc`, scoped to the agent's
ServiceAccount and narrower than the built-in `privileged` SCC — and an
administrator applies it, not Krino. `deploy/privileges_test.go` fails the
build if the default install ever gains a cluster-wide write, secret access,
RBAC or SCC permissions, or a privileged pod.

## What is privileged, and what is not

Only the runtime sensor, and only when an administrator installs it. The
operator, the scan Jobs and the fix tests all run unprivileged in
`krino-system`, which enforces `pod-security.kubernetes.io/enforce:
restricted` — a privileged pod there is rejected, not admitted. The agent lives
in its own `krino-agent` namespace, which exists only if an administrator
applies an agent grant.

The Linux agent needs `hostPID` and `CAP_BPF`/`CAP_PERFMON`. Kernels before 5.8
need `CAP_SYS_ADMIN` instead; Krino never adds it — an administrator who wants
the agent on such nodes edits the grant and owns that decision. The Windows
agent is a separate grant again: a HostProcess container is `NT
AUTHORITY\SYSTEM` on the node, and a Windows estate without a sensor is
reported as unobserved rather than treated as quiet.

Everything works without the agent. You lose reachability, and the reports say
so plainly instead of pretending the code is unused.

## Fix tests in a cluster

A `FixTest` builds the candidate image with Podman inside an unprivileged Job —
no daemon, no socket, no node access — runs it with every capability dropped,
and writes the generated Containerfile back as a ConfigMap. The Containerfile is
an output people are meant to keep: it is the change that closes the finding.
Setting `verifyFixes` on a `Scan` opens one per act-now finding whose fix the
scanner can build, bounded by `maxConcurrent`.

## Signed namespace inventory

Choose a separate tenant stream, output directory and producer key per Scan.
Keep the administrative policy and public key independent of the transfer
directory. Review the selector before pinning its Kubernetes UID and generation.
The policy is a single JSON object with these fields.

| Field | Required value |
|---|---|
| schema | `krino.pod-policy/v1` |
| producer_key_sha256 | Lowercase SHA-256 hex of Ed25519 public SPKI DER |
| cluster, namespace | Stable cluster identifier and the operator namespace |
| scan_uid, generation | Scan UID and positive integer generation |
| application | Approved application name |
| valid_from, expires_at | UTC RFC 3339 times. Advance the start for each replacement |
| max_age_seconds | Integer 1 through 86400. Allow for polling and queue delay |

Provision identical policy bytes at producer and intake. Stage the PKCS8 PEM
key and policy into regular owner-only files under an administrator-controlled
path. Use a private 0700 output directory on bounded storage. Do not mount
database credentials in the operator or grant it access to Secrets. Restart
after key or policy changes. On the operator use

```sh
krino operator --interval 1m --handoff-policy /run/private/pods.json \
  --handoff-key /run/private/key.pem --handoff-dir /run/out
```

An approved transfer must deliver only the two 0600 output files to an isolated
intake directory. Keep paths and parents protected against substitution. On
the intake host, register the stream once, then run renew on a timer. Run the
existing [platform worker](platform-storage.md) separately. Read current
evidence with a reader login and the same independently pinned trust material.

```sh
krino-platform track --config /etc/krino/manager.json --stream west-blue \
  --policy /etc/krino/pods.json --interval 300
krino-platform renew --config /etc/krino/manager.json --stream west-blue \
  --policy /etc/krino/pods.json --key /etc/krino/producer.pem \
  --input /var/lib/krino/incoming/snapshot.json --signature /var/lib/krino/incoming/snapshot.sig
krino-platform current --config /etc/krino/reader.json --stream west-blue \
  --policy /etc/krino/pods.json --key /etc/krino/producer.pem
```

The exporter requires a nonempty selection of at most 1,000 active pods
within the snapshot size and complexity limits. It signs the selection,
including unresolved container counts. Runtime image IDs may refer to
image configurations. They do not establish registry manifest identity.
The signature authenticates the producer. It cannot prove completeness of
its source inventory. Each pod retains four unavailable scanner runs.

`InventoryExported=True` confirms local publication only. A changed Scan
generation, deletion, empty result or failed collection stops fresh output.
Previously published evidence remains historical and can still be read as
current until its validity deadline or policy replacement. Replace the policy
promptly when authorization changes. A reader racing publication must retry
the complete pair on the next pass. Never treat failed verification as an
empty inventory. Live cluster transport, storage permissions and key rotation
require administrator acceptance.

### Scheduled inventory

For a single approved ScanSchedule replace `scan_uid` with `schedule_uid`
and pin that object's generation in the policy. Install the optional
[namespace role and binding](../deploy/operator/schedule-rbac.yaml) alongside
the usual operator role in the selected namespace. Use one replica, a
dedicated stream and a single writer per output directory. Set
`--interval 15s`. Use `spec.schedule: "*/5 * * * *"` for five-minute
inventory and put the local workload selectors in `spec.scanTemplate.targets`.
An empty list selects the whole namespace. Review that scope explicitly.

The five numeric UTC fields support lists, inclusive ranges and positive
steps on stars or ranges. Sunday is 0. Use day of month or weekday when
both are restricted. Names, aliases, seconds, gates, policy overrides,
fix tests and TTLs are unsupported. Suspend stops new exports. Re-pin
the generation after resuming or editing the template.

Only a poll in the matching minute can fire. No backfill occurs after an
outage. An authenticated current-slot output can recover a failed status
patch. Monitor lastScheduleTime, InventoryExported, platform renewal and
actual evidence expiry separately. Keep the renewal interval below the
inventory period and allow for transfer delay in max_age_seconds.
The controller directly publishes inventory without creating Jobs or child
Scans. History lives at intake, so historyLimit does not prune it. A local
export never satisfies scanner acceptance.
