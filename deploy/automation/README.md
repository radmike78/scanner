# Optional lab preflight on Linux

See [offline guest updates](guest/README.md) for the separately authorized VM profile. The limitations below apply to lab-preflight.

For the separate, explicitly authorized certifi upgrade and recovery exercise see the [disposable lab](lab/README.md). These approvals and execution images are not interchangeable.

Krino can request an offline package simulation inside a **disposable Debian execution image**. The image itself is the entire lab. It cannot reach a guest, modify a package, restart a service or close a finding. Keep this optional worker off the scanning host and separate from the browser. The rootless evaluation has no worker credentials.

## Prepare the environment

1. Use a dedicated non-root account per lab tenant on a disposable Linux worker with rootless Podman at `/usr/bin/podman`, cgroup v2 CPU, memory and PID enforcement, user namespace mappings and private local storage supporting durable exclusive creates. Use trusted Podman configuration with no custom mounts, hooks or remote connections. Check `podman info` and verify limits on the worker before use. Keep SELinux and seccomp enabled. No daemon socket or shared home.
2. Independently approve the full digest, provenance, SBOM, package indexes and dependency lock for a Debian 13 execution image. Require a working UID 65534, Python 3.12+ at `/usr/bin/python3`, system-installed ansible-core 2.21.7, ansible-runner 2.4.3, built-in modules, apt and dpkg, an English UTF-8 locale, installed test package and local signed package metadata. Exclude credentials, custom plugins, VOLUME declarations, ONBUILD steps, package hooks and remote inventory. Import the approved base through the administrator's trusted offline process. No base ships here. Review GPL obligations for Core, Apache terms for Runner and Builder, transitive notices and the vendor support policy before redistribution.
3. Use a private trusted build environment with ansible-builder 3.2.0. Builder stages the reviewed worker and role files. See [offline package trials](package-trials.md) for the separately authorized package command. The offline Containerfile uses the already provisioned base and avoids intermediate dependency downloads. Set BASE to the approved repository reference including its manifest digest. Run from the repository root with a fresh output directory.

```sh
umask 077
python3 -IB deploy/automation/test_context.py
python3 -IB deploy/automation/create_context.py "$BASE" "$PRIVATE_DIR/context"
podman build --pull=never --network=none --iidfile "$PRIVATE_DIR/id" "$PRIVATE_DIR/context"
```

Verify the resulting **full local image ID** and inspect the resulting configuration independently. Reject inherited mounts, unauthorized content or extra entry points. A build is insufficient evidence of isolation. On a disposable Debian test account with the same Runner and Core versions, `python3 -IB deploy/automation/test_runner.py` exercises the role directly, including a no-change simulation and negative cases. It reads local base-files metadata and checks package database health. It does not test Podman isolation.

## Supply a one-use permit

Use a persistent, trusted parent and a private 0700 state directory with regular 0600 or 0400 files owned by this account. Do not accept a user-selected state path from a service. Only the trusted operator may provision policy, state, local image and keys. The local account is a trust boundary. Keep the two private signing keys outside it. Digests are lowercase SHA-256 of **exact file bytes**, without prefixes.

* Supply `snapshot.json`, detached 64-byte Ed25519 `snapshot.sig`, canonical public key `producer.pem` and independently protected `coverage.json` under the existing krino.coverage/v1 contract. Require a current, complete signed lab assessment. The first dependency wave must contain a single-target host campaign with no holds, explicit affected dispositions, a Debian package name as component and the exact `package=version` proposal on every observation. Include owner, restart, recovery and maintenance details. Each observation must include `"package_scope":{"ecosystem":"deb","distribution":"debian-13","platform":"linux/amd64","stream":"trixie"}`. Verify the exact image platform, release and software stream. The preflight permit must expire **strictly before the window starts** and strictly before the assessment validity deadline. Equality is rejected. No preflight during the maintenance window.
* The administrator provisions `inventory.json` with exactly `tenant`, `target` (matching the host ID), `provider` set to `ansible-runner`, `image_id` (64 hex characters) and `approver_hex` (raw Ed25519 public key in hex, independent of producer). The approver must check that the lab image represents the named host and confirm candidate support. Krino only checks a package inside that image.
* Have the separate approver sign the exact bytes of `permit.json` with Ed25519 and supply the raw 64-byte `permit.sig`. Require schema `krino.lab-preflight/v1`, `inventory_sha256`, `snapshot_sha256`, `coverage_sha256`, a fresh random 32-byte hex `nonce`, UTC RFC3339 `issued_at` and `expires_at` (at most one hour, more than one minute remaining), `package_name`, `installed_version` and `candidate_version`. Reject stale approvals and any policy mismatch. Never issue a permit for a production host.

Run `krino lab-preflight --state "$PRIVATE_DIR/state"`. The local provider uses a fixed command and entry point, no external network, no host mounts, no image pulls, read-only root, dropped capabilities, no new privileges, 64 processes, one CPU, 384 MiB, 64 MiB scratch and a 45-second container timeout. The host waits at most 50 seconds for execution plus process cleanup. Ctrl-C cancels the request. If the client dies, independently confirm container termination before retrying. Retain the signed inputs, nonce.reserved and nonce.result records privately. A crash may leave only a reservation. Never delete reservations to retry. Investigate first and obtain fresh approval. Local records are not independently tamper-proof.

Only exit zero with `preflight_passed` indicates all five expected tasks reported unchanged success. Exact installed version, non-downgrade, local resolver simulation and dpkg audit do not prove package availability at deployment time, service health, patch efficacy or successful rollback. Missing or failed checks block the workflow. This preflight command has no apply mode. AWX, AAP, other providers, guest testing and real rollout remain unavailable.
