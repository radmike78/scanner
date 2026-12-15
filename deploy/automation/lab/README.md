# Disposable certifi upgrade and rollback

**Evaluation only.** This worker installs two real, pinned wheels in a fresh virtual environment, checks them and restores the baseline before destruction. It cannot select a customer workload. It has no external network, remote inventory, production credentials or deployment action. Only the restricted hosted test uses temporary test approval keys. Do not reuse them.

## Run both acceptance cases

Use a dedicated non-root test account on Linux amd64 with rootless Podman, private namespaces, working cgroup v2 limits, Python 3.12 with pip, curl, Go matching go.mod and trusted Podman configuration. The tested hosted OS is Ubuntu 24.04. Keep SELinux and seccomp enabled. Use a private working directory. Build-time access is required for the pinned Python base, public PyPI wheels and Go dependencies. Review platform and supply-chain suitability before importing. The pinned wheel requirements are specific to CPython 3.12 Linux x86-64. The base is a digest-pinned Python 3.12 slim Bookworm image. This is a rebuild recipe with explicit input pins. Bit-identical image builds and customer approval of the image are outstanding.

From the repository root, in Bash, use the following commands only in an authorized disposable lab. The test temporarily authorizes the newly built image for both fixed scenarios with test-only keys. No external server is required.

```bash
set -euo pipefail
umask 077
image=$(bash deploy/automation/lab/build.sh)
[[ "$image" =~ ^[0-9a-f]{64}$ ]]
KRINO_DISPOSABLE_CERTIFI_IMAGE="$image" go test -count=1 -v \
  -run '^TestRootlessCertifiRehearsal$' ./internal/automation
go build -o ./krino ./cmd/krino
./krino rehearse
```

Require both subtests to **run and pass**. A missing environment variable skips the opt-in test. Expect `lab_checks_passed` for upgrade and `blocked` for health-failure. Each must return baseline 2024.6.2, candidate 2026.11.20, recovery 2024.6.2. An absent worker, invalid permit, incomplete tests or failed recovery is a failure. The negative case changes only the temporary client's readiness flag and must fail exactly service health and configuration. The permit is consumed even if the worker fails. Confirm no orphan container remains after interruption.

## Review what was tested

- [CVE-2024-39689](https://github.com/certifi/python-certifi/security/advisories/GHSA-248v-346w-9cwc) covers GLOBALTRUST 2020. Its first fixed release 2024.7.4 still includes a second withdrawn root.
- [CVE-2026-144304](https://github.com/advisories/GHSA-6q48-6c7w-9gw2) covers emSign ECC Root CA - G3. GitHub reports critical severity and CWE-295. A client using this trust path could accept an impersonated peer. Network reachability, actual interception and local compromise have not been established. Check affected clients and their active trust configuration. Rehearse service restarts and test required certificate chains before any change.
- On 2026-12-15 the [baseline](https://pypi.org/pypi/certifi/2024.6.2/json) and [candidate](https://pypi.org/pypi/certifi/2026.11.20/json) PyPI release records were checked against those advisories and wheel hashes. Recheck both records before reuse. These two fixed historical checks never establish general coverage, current vendor support or absence of new CVEs. Missing KEV, CVSS or EPSS values remain unknown.
- Ansible runs a fixed role with explicit versions, no dependency resolution and no index access. A separate Python probe measures the installed version, bundle hash, actual DER fingerprints, dependency set, trust-bundle API, configuration and health of a disposable TLS client over a private socket pair. The median measures seven local context loads and health requests. It is a smoke threshold, not a service benchmark.
- Go checks the exact probe digest, wheel and bundle hashes, all three phases, expected advisory sets, health, dependencies, API, configuration and latency. Require a positive median of at most one second per phase and candidate median at most three times baseline plus 5 ms. Restoring the withdrawn roots intentionally demonstrates recovery on the temporary copy. The copy is discarded. Never restore the affected package on an operational system.
- The test suite and decision policy are outside the role. The probe shares its sandbox and trust boundary. Both an independent external verifier and complete before/after scanning with current feeds remain required. The four vulnerability scanners are recorded as not selected. No version is certified safe.

## Separately authorized assisted mode

Advisory is the CLI default. Autonomous mode is rejected. For a private trial, use an independently reviewed local image ID and a separate operator-controlled 0700 directory for each tenant. Keep its durable reservation history. No signing key belongs on the worker. Provision these regular single-link files owned by the test account at mode 0600 or 0400.

1. Supply `inventory.json` with exactly `tenant`, `provider` set to `ansible-runner`, `target` set to `certifi-rehearsal`, `image_id` as the full 64-character local ID, and `approver_hex` as the independently pinned raw Ed25519 public key. Tenant names use 1–63 lowercase letters, digits, periods or hyphens, beginning with a letter or digit.
2. The approver reviews the image contents and checks the inventory. Create `rehearsal.json` with exactly `schema` set to `krino.certifi-rehearsal/v1`, `inventory_sha256` over exact inventory file bytes, `nonce` as a new random 32-byte hex value, UTC RFC3339 `issued_at` and `expires_at` (up to 15 minutes with more than one minute remaining), and `scenario` set to `upgrade` or `health-failure`. Use lowercase hex without prefixes. Sign the exact permit bytes off-worker. For example, the approval authority can use `openssl pkeyutl -sign -rawin -inkey "$APPROVER_PRIVATE_KEY" -in rehearsal.json -out rehearsal.sig`. Transfer only the document and raw 64-byte signature. A Debian preflight permit cannot authorize this operation.
3. Invoke once. Neither a retry nor a format change may reuse a permit. The 48-second Podman lifetime limits a detached worker after cancellation. Preserve the signed inputs, nonce.reserved, nonce.result, job status and exact image ID in protected audit storage. An incomplete reservation requires investigation. Receipts are local records and require separate protection.

```bash
umask 077
./krino rehearse --mode assisted --state "$STATE" >receipt.json
```

The unhealthy case deliberately returns nonzero. Preserve any receipt. Never treat a nonzero status as an authorization. To review an existing completed receipt without running again, extract the observations in a private directory. Use a fresh directory for each case. The replay has no signature authority. Its observations do not contain an authenticated execution time. For the historical report, `captured_at` uses the pinned advisory review day at midnight UTC. Treat that date only as a review reference. A newly executed assisted trial retains its actual finish time. Neither path refreshes advisory observations. The root-policy `source_sha256` hashes Krino’s compact, typed JSON encoding of the full observations across all three phases, so a different request or test outcome changes the snapshot digest. Blocked replays also return nonzero after producing diagnostic output.

```bash
python3 -c 'import json; print(json.dumps(json.load(open("receipt.json"))["observations"]))' >observations.json
./krino rehearse --observations observations.json --format dashboard >workspace.html
./krino rehearse --observations observations.json --format before >before.json
./krino rehearse --observations observations.json --format after >after.json
./krino rehearse --observations observations.json --format recovery >recovery.json
```

Open workspace.html locally and choose **Review validation results**. Expand **Campaigns** to inspect an individual finding. To repeat screenshot checks with Chromium and Playwright installed, put both workspaces below `upgrade/` and `health-failure/` and run `python3 -IB scripts/rehearsal_browser.py "$PARENT"` from the repository root. Use only trusted Krino-generated HTML.

## Operational boundaries

Use a dedicated account without configuration hooks, implicit mounts, application credentials or remote connections. The worker uses UID 65534, no host mounts or pull at runtime, a read-only image, no capabilities, no new privileges, private IPC, 8 MiB non-executable shared memory and 128 MiB non-executable scratch, one CPU, 512 MiB memory and 64 processes. A read-only shared memory failure indicates missing private scratch. Do not enable privileged mode or host IPC. Keep the image local. Review MPL-2.0 for certifi, GPL-3.0-or-later for ansible-core, Apache-2.0 for Runner, Python and Debian terms and all transitive notices before redistributing anything. No vendor subscription is required for this isolated test.
