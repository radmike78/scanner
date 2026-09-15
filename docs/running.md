# Running the scanner

One static binary, `krino`, plus an optional agent and control plane. Nothing
below assumes a particular Kubernetes distribution, and nothing VM-related is
installed or mentioned unless VMs are actually found.

Everything here describes the target design; what exists today is
[`cmd/krino`](../cmd/krino) over a scan bundle. See
[roadmap.md](roadmap.md).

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
krino scan image quay.io/acme/payments:1.8.2 --format sarif > results.sarif
```

Local images come straight from `containers/storage`, which `krino` reads
directly:

```
krino scan image --local localhost/payments:dev
```

An image that exists only in a Docker daemon's storage is the one gap this
choice creates: push it, or `docker save` it and scan the tarball. The tool does
not talk to a Docker socket.

Running containers are scanned through `/proc/<pid>/root`, whatever started
them:

```
sudo krino scan running --all
```

The runtime agent starts in learn mode — two weeks of baselining before it
routes a single alert:

```
podman run -d --name krino-agent --pid=host --cgroupns=host --privileged \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  ghcr.io/acme/krino:latest agent --mode learn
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
unprivileged and reports what happened. Add `--dry-run` to see the Containerfile
and the exact podman commands without running anything. See
[fix-verification.md](fix-verification.md).

## Kubernetes, any distribution

```
helm install scanner oci://ghcr.io/acme/charts/scanner -n scanner --create-namespace
```

That installs three things, and only the first is mandatory:

1. **A scan Job** (and a CronJob for rescans) that inventories images from the
   cluster's workloads, using each workload's own `imagePullSecrets` so private
   registries work without a second credential store.
2. **The agent DaemonSet**, if you want runtime correlation. It needs
   `hostPID: true`, `CAP_BPF` and `CAP_PERFMON` (on kernels before 5.8,
   `CAP_SYS_ADMIN`), and a read-only mount of `/sys/kernel/debug` where BTF is
   unavailable. It ships with CPU and memory ceilings set, and enforces them
   itself.
3. **The control plane**, if you want history, dashboards and fleet-scale
   correlation. Everything else works without it.

RBAC is read-only and deliberately narrow: `get`/`list`/`watch` on pods, nodes,
services, ingresses and the workload controllers, plus `get` on the
`imagePullSecrets` those workloads name. It never needs cluster-wide secret
access, and a chart that asks for it should be rejected.

Windows nodes get their own DaemonSet — a HostProcess container with
`nodeSelector: kubernetes.io/os: windows`, running the ETW sensor, since there
is no eBPF on Windows hosts:

```yaml
securityContext:
  windowsOptions:
    hostProcess: true
    runAsUserName: "NT AUTHORITY\\SYSTEM"
```

Without it, Windows workloads are still inventoried; they simply have no runtime
evidence, and the reports say so rather than treating them as quiet.

### OpenShift

The privileged DaemonSet needs a SecurityContextConstraint. **The operator ships
and binds its own**, scoped to its ServiceAccount — you should not have to run
`oc adm policy add-scc-to-user privileged`, and a tool that asks you to is one
your platform team is right to refuse. Images in the internal registry are read
with the scanner's ServiceAccount token, no extra pull secret needed.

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
- run: krino scan image $IMAGE --format sarif --output results.sarif --fail-on act_now
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: results.sarif }
```

`--fail-on act_now` fails the build only on findings that survived
prioritization — reachable, exploitable, exposed — rather than on a severity
count, which is what makes a gate people keep rather than disable. Add
`--fail-on-stale` to refuse to pass a build whose vulnerability data was too old
to be meaningful.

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
