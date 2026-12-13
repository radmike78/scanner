# Cluster manifests

The base runs one namespace-local inventory controller. A signed image and
live acceptance are pending. Use an administrator-reviewed private build
pinned by digest in a disposable namespace. Do not use the development tag.

`krino operator` reads the projected namespace, CA and rotating token. It
polls once per minute by default. Use `--once` for a single pass. It lists
Scans, Exceptions and pods only in that namespace. Place the Role, binding,
service account and Deployment together in each approved namespace. Keep
CRDs and namespace creation under cluster administrator control. When
upgrading from the draft manifests, **remove the old krino-operator
ClusterRoleBinding and ClusterRole** after reviewing dependencies. Applying
Kustomize alone does not revoke old grants. Never grant the optional agent
privileges to this account.

Scan status records selected non-terminating pods, running containers and
distinct nonempty runtime image IDs. A missing ID is counted separately.
Unsupported targets, foreign namespaces and incomplete pages are explicit.
`InventoryReady` requires the current observed generation. It is a last
observation, with no freshness guarantee. `Ready` remains false. This
controller neither scans images nor runs Jobs. The expiry controller
updates exception state without approving exceptions. A version conflict
requires a fresh read next pass. Failure backoff is capped at 15 minutes.
Each collection is capped at 16 MiB, 4 MiB per response, 200 objects per
custom resource type and 2,500 pods. Check RBAC and collection size on
incomplete passes. Stopping the Deployment stops writes, leaving evidence
intact. Use separate service accounts per cluster.

## The rule

The default install grants **no escalated privilege**. Anything stronger is a
separate directory under `grants/`, and only an administrator applying it on
purpose can give it. Krino holds no permission to create roles, bindings or
SecurityContextConstraints, so it cannot widen its own access, and nothing in
it adds a capability or a grant "where it must".

`deploy/privileges_test.go` enforces this on every `go test ./...`: the base
install may not write outside Krino's own resources, read secrets, touch RBAC
or SCCs, run anything privileged, include a grant, or pull a moving or foreign
image.

## What each part grants

| Apply | Who decides | What it grants |
|---|---|---|
| `kubectl apply -k deploy/` | Default | List local pods, Scans and Exceptions. Patch only Scan and Exception status. No cluster binding or Job creation. |
| `grants/pull-secrets/` | Administrator, **per namespace** | `get` (not `list`) on secrets in the namespaces you bind it to, so private images there can be scanned. There is no cluster-wide binding on purpose. |
| `kubectl apply -k deploy/grants/agent-linux` | Administrator | The Linux runtime agent in its own `krino-agent` namespace: host PID namespace, read-only `/proc` and `/sys/kernel/debug`, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`. Not privileged mode, not `CAP_SYS_ADMIN`. |
| `kubectl apply -f deploy/grants/rbac-read/` | Administrator | Read-only `get`, `list`, `watch` on roles, role bindings, cluster roles and cluster role bindings, so the plan can say what an exploited container's service account could do next. It reads permissions, never Secrets. The same answer is available with no grant at all: export the objects with `kubectl` and pass them to `krino plan --k8s`. |
| `oc apply -f deploy/grants/openshift-scc/scc.yaml` | Administrator, OpenShift only | A SecurityContextConstraints allowing exactly the agent's DaemonSet, scoped to its ServiceAccount. Narrower than the built-in `privileged` SCC. |
| `kubectl apply -k deploy/grants/agent-windows` | Administrator | The Windows ETW agent as a HostProcess container — **`NT AUTHORITY\SYSTEM` on every Windows node**. The strongest grant here; separate from the Linux agent so it can be declined on its own. |

## Revoking

Delete what you applied: `kubectl delete -k deploy/grants/agent-linux`,
`kubectl delete -f deploy/grants/rbac-read/`, or
delete the `krino-pull-secrets` RoleBinding in a namespace. Nothing in the
base install depends on a grant being present.

## Images

Images are set in one place per directory, in the kustomization's `images`
block, and come from `ghcr.io/radmike78/krino`, a namespace this project owns.
Once a signed release exists, replace `newTag` with the release `digest`.
