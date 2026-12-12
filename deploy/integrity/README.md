# Offline integrity worker

This optional Job answers one question. Do the local bytes for a pinned
single-platform OCI manifest, its config and every referenced layer match
their SHA-256 digests and declared sizes? A receipt makes no claim about
publisher identity, platform selection, packages, vulnerabilities, or scanner
coverage. Never use a receipt as a completed engine run. No change to
`krino engine-check` or the default deployments.

## Disposable check

On Linux with Go 1.27.5 and locked modules, from the repository root run

```sh
go test -count=1 ./cmd/krino-integrity
scripts/worker_integration.sh podman
```

The first command exercises the loopback registry and local reader. The second
builds a scratch worker locally, starts an anonymous registry on a random
loopback port, pushes an image containing only note.txt, fetches by digest
and closes the registry. It tests two non-root UIDs against the same
read-only files, then requires rejection of a one-byte substitution with no
receipt. It uses a private SELinux label for the disposable Podman fixture.
No external image, credentials, persistent service, untrusted executable,
runtime socket inside the container or publication step is needed. Normal
exit removes the fixture and test image tag. Use an ephemeral machine to
discard build cache and handle abrupt termination.

The runtime supplies isolation directly. Running Bubblewrap inside a container
depends on permission to create nested namespaces. An unprivileged rootless
Docker probe here refused that operation. Neither rootless Podman nor the
restricted-v2 SCC guarantees it. Do not add capabilities, disable seccomp,
change SCCs or enable privileged containers to make nesting work. The worker
has no subprocess path. It requires a non-root UID, no-new-privileges,
seccomp filtering, zero capability sets, read-only root and input, and
visible cgroup v2 limits no higher than 500m CPU and 128 MiB memory.
Missing controls stop execution. The runtime must enforce network isolation
and PID limits separately. The worker reads at most 2 GiB of unique content,
including a manifest up to 1 MiB and up to 128 layer descriptors. It never
extracts layers. Termination and the 90-second deadline are cooperative
between reads. Use reliable local storage and an outer job deadline.

## Private Actions setup

The Worker isolation workflow runs the Docker variant on hosted Ubuntu
for private main pushes and pull requests. Require disposable-oci in branch
protection. No product credentials are needed. For the additional manual
rootless-podman check an administrator must first

1. Restrict a runner group to this repository and the reviewed
   `.github/workflows/worker-integration.yml@refs/heads/main` workflow.
   Protect main, the workflow and the krino-rootless environment with
   review and main-only deployment rules. Never accept PR jobs on that group.
2. Supply a fresh single-use Linux x64 runner labeled krino-rootless with no
   privileged socket, production credentials or access to internal services.
   Configure a non-root Podman account with at least 65,536 mapped subordinate
   UIDs and GIDs, supported user namespaces, default seccomp and systemd
   cgroup v2 delegation for cpu, memory and pids. Verify local rootless
   Podman and the effective limits. Use Go 1.27.5 with the verified module
   cache preloaded. The manual job sets GOPROXY=off.
3. Dispatch Worker isolation on main. Inspect both jobs separately.
   A skipped manual job supplies no evidence of Podman compatibility.

## Render for Kubernetes or OpenShift

Kustomize v5.8.3 renders the templates locally. Both pins are mandatory.
Supply an approved private worker image digest for the configured repository
and a separately authenticated manifest pin. No worker image is published by
this project. A local image ID is insufficient for the Kubernetes image pin.

```sh
scripts/render_integrity.sh kubernetes "$WORKER_DIGEST" "$MANIFEST_DIGEST" > worker-k8s.yaml
scripts/render_integrity.sh openshift "$WORKER_DIGEST" "$MANIFEST_DIGEST" > worker-ocp.yaml
```

Use a dedicated krino-integrity namespace enforcing restricted admission.
Pre-establish default-deny ingress and egress with an enforcing CNI before
creating the Job. Check for additive policies, injected sidecars and extra
mounts. Enforce pod PID limits at the node. Ensure private cgroup namespaces
and a snapshot-backed krino-immutable-input PVC with no concurrent writers,
arbitrary-UID read access and only the expected OCI blobs under blobs/sha256.
Provide image pull authorization through the platform without mounting
credentials. Use a fresh namespace for each test. Inspect the admitted pod,
effective SCC on OpenShift, network isolation and resource limits. Preserve
the receipt only on successful Job completion before the five-minute TTL.
Remove the namespace and disposable storage after the check. Local renders
cannot validate admission or runtime enforcement.
