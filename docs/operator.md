# The Krino operator

API: [`pkg/apis/krino/v1alpha1`](../pkg/apis/krino/v1alpha1) · manifests:
[`deploy/`](../deploy) · decisions: [`pkg/operator`](../pkg/operator)

> **Not installable yet.** The control loops are not implemented and no image is
> published. The manifests define the access the operator will run with.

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

## Status of this scaffold

The API types, the generated CRDs, the manifests and the decision logic are
here and tested. The controller loops themselves — managers, informers, owned
Jobs and DaemonSets — are the next piece of work, and they are the mechanical
part: every judgement they need is already written down and covered by tests in
`pkg/operator`.
