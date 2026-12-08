# Running the scanner

One static binary, `krino`, plus an optional agent and control plane. Nothing
below assumes a particular Kubernetes distribution, and nothing VM-related is
installed or mentioned unless VMs are actually found.

**What works today:** `krino scan IMAGE` against any OCI registry (public or
private), `triage`, `verify`, `rebase`, `autofix`, `urgent`, `reeval`,
`absorb`, `feeds`, `explain` and `validate`. Build it with `go build
./cmd/krino`; no binaries are published yet.

**Not built yet**, and marked as such below: scanning local images from
`containers/storage`, scanning running containers, the runtime agent, the
Kubernetes install, and VM scanning. See [roadmap.md](roadmap.md) and
[deploy/README.md](../deploy/README.md).

## A single container host (Podman)

Podman is the only container engine this tool drives. No daemon, no socket, it
runs rootless, and a command that works on a laptop works unchanged inside an
unprivileged CI pod. Containers *run by* Docker, containerd or CRI-O are still
scanned — through `/proc`, which needs none of their tooling.

Scanning an image needs no engine at all: images are pulled over the OCI
distribution spec, using the credentials already in
`$XDG_RUNTIME_DIR/containers/auth.json` or `~/.docker/config.json`. Private
registries also take `--pull-secret`, `--auth-file`, `--username`/`--password-stdin`
or `--token`; see [scanning.md](scanning.md#private-registries).

```
krino scan quay.io/acme/payments:1.8.2 --format sarif > results.sarif
```

In CI, gate on it. `--fail-on act_now` fails the job when anything needs action
now, and also when part of the image could not be inventoried (an rpm distribution
without an advisory feed, an unverified pull) — an image that was not fully scanned has not
passed. `--allow-gaps` accepts that deliberately.

```
krino scan quay.io/acme/payments:1.8.2 --fail-on act_now
```

*Not built yet:* local images straight from `containers/storage`:

```
krino scan --local localhost/payments:dev
```

An image that exists only in a Docker daemon's storage is the one gap this
choice creates: push it, or `docker save` it and scan the tarball. The tool does
not talk to a Docker socket.

*Not built yet:* running containers, through `/proc/<pid>/root`, whatever
started them:

```
sudo krino scan running --all
```

*Not built yet:* the runtime agent, which starts in learn mode — two weeks of
baselining before it routes a single alert. Running it is a decision for
whoever administers the host: it needs the host PID namespace and three kernel
capabilities. It does not need `--privileged`, and the design does not ask for
it:

```
podman run -d --name krino-agent --pid=host --cgroupns=host \
  --cap-drop=ALL --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_RESOURCE \
  --security-opt=no-new-privileges --read-only \
  -v /proc:/host/proc:ro -v /sys/kernel/debug:/sys/kernel/debug:ro \
  ghcr.io/radmike78/krino:0.0.1-dev agent --mode learn
```

### Rootless Podman

Run as the owning user so storage and `auth.json` resolve, and expect UID
mapping: paths inside the container are remapped through a user namespace, and
`fuse-overlayfs` layers are not where a rootful lookup expects them. `krino`
handles the mapping but has to be told whose containers to look at:

```
krino scan running --all --rootless-user alice
```

The eBPF agent still needs root on the host, whatever the containers do.

For periodic scans, a systemd timer beats a scheduler:

```
# /etc/systemd/system/scanner.service   (Type=oneshot)
ExecStart=/usr/local/bin/krino scan running --all --format sarif --output /var/log/scanner/latest.sarif
```

### Testing a fix on the same host

```
krino verify --bundle scan.json --finding CVE-2022-37434 \
  --smoke-test /usr/local/bin/selftest
```

That writes a Containerfile, builds the candidate with Podman, runs it
unprivileged and reports what happened.

It runs under **rootless Podman only**, and refuses otherwise. The build
executes the image under test, so its root has to be your own unprivileged
user, not root on the machine. If rootful Podman is a deliberate choice on a
build host, an administrator passes `--allow-rootful-podman`. Every package
name, version and user taken from the image is checked against its format
before it reaches the Containerfile, so an image cannot smuggle commands into
its own fix test. Add `--dry-run` to see the Containerfile
and the exact podman commands without running anything. See
[fix-verification.md](fix-verification.md).

## Kubernetes, any distribution

**Scanning a cluster from outside works today:** add it as an integration,
have an administrator apply the read-only grant Krino prints, and run
`krino scan --cluster NAME`. See [integrations.md](integrations.md) for
OpenShift, Rancher, EKS, AKS, GKE, Nutanix, vSphere and generic Kubernetes.

Running Krino *inside* the cluster is *not installable yet* — the operator's control loops are not implemented and no
image or chart is published. [`deploy/`](../deploy) holds the manifests, so the
access below can be reviewed now. The default install grants no escalated
privilege; everything stronger is a separate grant an administrator applies.

```
kubectl apply -k deploy/
```

The design installs three things, and only the first is part of the default:

1. **A scan Job** (and a CronJob for rescans) that inventories images from the
   cluster's workloads, using each workload's own `imagePullSecrets` so private
   registries work without a second credential store.
2. **The agent DaemonSet**, only if an administrator applies
   `deploy/grants/agent-linux`. It runs in its own `krino-agent` namespace and
   needs `hostPID: true`, `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE`, and
   a read-only mount of `/sys/kernel/debug` where BTF is unavailable. Kernels
   before 5.8 need `CAP_SYS_ADMIN`, which Krino never adds for you. It ships
   with CPU and memory ceilings set, and enforces them itself.
3. **The control plane**, if you want history, dashboards and fleet-scale
   correlation. Everything else works without it.

RBAC is read-only and deliberately narrow: `get`/`list`/`watch` on pods, nodes,
services, ingresses and the workload controllers, with Jobs created only in
Krino's own namespace. **No secret access by default.** To scan private images,
an administrator binds `deploy/grants/pull-secrets` into the namespaces they
choose, which allows `get` (not `list`) on secrets there. There is deliberately
no cluster-wide binding, and a chart that asks for one should be rejected.

Windows nodes get their own DaemonSet, only if an administrator applies
`deploy/grants/agent-windows` — a HostProcess container with `nodeSelector:
kubernetes.io/os: windows`, running the ETW sensor, since there is no eBPF on
Windows hosts. This is the strongest grant Krino can be given:

```yaml
securityContext:
  windowsOptions:
    hostProcess: true
    runAsUserName: "NT AUTHORITY\\SYSTEM"
```

Without it, Windows workloads are still inventoried; they simply have no runtime
evidence, and the reports say so rather than treating them as quiet.

### OpenShift

The agent DaemonSet needs a SecurityContextConstraint. It is in
`deploy/grants/openshift-scc`, scoped to the agent's ServiceAccount and
narrower than the built-in `privileged` SCC, and **an administrator applies
it** — Krino holds no permission over SCCs and cannot grant itself one. You
should not have to run `oc adm policy add-scc-to-user privileged`, and a tool
that asks you to is one your platform team is right to refuse.

Images in the internal registry are pulled with the scanner's ServiceAccount
token, which works only in namespaces where an administrator has granted that
account the `system:image-puller` role. Same rule: a grant, per namespace,
never assumed.

### VMs

The VM scanner installs only when the cluster actually has the VM CRDs. No VM
components are deployed, no VM permissions are requested, and no VM wording
appears in any report for a cluster that runs containers only — the reports are
shaped by what the scan found, not by what the product supports.

Where VMs are present, three paths are used automatically: containerDisk images
come through the ordinary image puller; PVC-backed disks are read from a CSI
`VolumeSnapshot` mounted read-only in a scanner Job; live VMs are scanned from a
snapshot rather than from inside. Give the scanner Job `/dev/kvm` if the nodes
have it — without it, guest mounting falls back to emulation and gets slow
enough to change your scheduling.

## CI

```yaml
- run: krino scan "$IMAGE" --format sarif --fail-on act_now > results.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()   # upload the results even when the gate failed the job
  with: { sarif_file: results.sarif }
```

SARIF goes to standard output; `--output` writes the full scan bundle instead,
for `triage`, `verify` or `explain` later. The gate also fails when part of the
image could not be inventoried, unless you pass `--allow-gaps`.

`--fail-on act_now` fails the build only on findings that survived
prioritization — reachable, exploitable, exposed — rather than on a severity
count, which is what makes a gate people keep rather than disable. To refuse a
build whose vulnerability data was too old to be meaningful, save the bundle
with `--output scan.json` and gate on `krino triage --bundle scan.json
--fail-on-stale` (the freshness check lives in `triage`, not `scan`).

## Air-gapped

```
# on a connected host
krino db export --output scanner-db-2026-09-15.tar.zst

# inside the enclave
krino db import scanner-db-2026-09-15.tar.zst   # signature verified on import
```

Same signed bundle as the online updater uses, so the disconnected path is not a
second code path that rots. `krino feeds` reports how old the imported data is
and refuses to pretend an unsynced source is a clean one.
