# Cluster manifests

> **Not installable yet.** The operator's control loops and the runtime agent
> are not implemented, and no image is published. These manifests exist so the
> access Krino will run with can be reviewed now, before there is anything to
> install. Use the `krino` CLI today; see [docs/running.md](../docs/running.md).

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
| `kubectl apply -k deploy/` | Default | **Read-only** inventory across the cluster: pods, nodes, services, namespaces, ServiceAccounts, workloads, ingresses, routes, CRDs. Full control of Krino's own `krino.dev` resources. Jobs, leases, events and configmaps **only inside `krino-system`**, which enforces the `restricted` Pod Security level. No secrets. No privileged pods. |
| `grants/pull-secrets/` | Administrator, **per namespace** | `get` (not `list`) on secrets in the namespaces you bind it to, so private images there can be scanned. There is no cluster-wide binding on purpose. |
| `kubectl apply -k deploy/grants/agent-linux` | Administrator | The Linux runtime agent in its own `krino-agent` namespace: host PID namespace, read-only `/proc` and `/sys/kernel/debug`, `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`. Not privileged mode, not `CAP_SYS_ADMIN`. |
| `kubectl apply -f deploy/grants/rbac-read/` | Administrator | Read-only `get`, `list`, `watch` on roles, role bindings, cluster roles and cluster role bindings, so the plan can say what an exploited container's service account could do next. It reads permissions, never Secrets. The same answer is available with no grant at all: export the objects with `kubectl` and pass them to `krino plan --k8s`. |
| `oc apply -f deploy/grants/openshift-scc/scc.yaml` | Administrator, OpenShift only | A SecurityContextConstraints allowing exactly the agent's DaemonSet, scoped to its ServiceAccount. Narrower than the built-in `privileged` SCC. |
| `kubectl apply -k deploy/grants/agent-windows` | Administrator | The Windows ETW agent as a HostProcess container — **`NT AUTHORITY\SYSTEM` on every Windows node**. The strongest grant here; separate from the Linux agent so it can be declined on its own. |

Without any grant, Krino still scans public images and reads cluster
inventory. Reports say plainly what each missing grant costs — private images
unscanned, reachability unobserved — rather than treating the gap as a clean
result.

## Revoking

Delete what you applied: `kubectl delete -k deploy/grants/agent-linux`,
`kubectl delete -f deploy/grants/rbac-read/`, or
delete the `krino-pull-secrets` RoleBinding in a namespace. Nothing in the
base install depends on a grant being present.

## Images

Images are set in one place per directory, in the kustomization's `images`
block, and come from `ghcr.io/radmike78/krino`, a namespace this project owns.
Once a signed release exists, replace `newTag` with the release `digest`.
