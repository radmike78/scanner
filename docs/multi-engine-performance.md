# Multi-engine scanning and performance

Required container adapters: Trivy, Clair, Grype; retain native Krino engine. Falco is optional runtime evidence, not a CVE scanner vote. Default comprehensive profile uses three external engines; native scan is separately configurable and benchmarked. Quick profile uses one available engine and clearly labels lack of consensus. Advanced profile permits explicit selection. Never silently omit required engines.

Resolve mutable tags once to immutable digest and platform. Share registry acquisition and local OCI artifacts where adapters support them; Clair may require its own service/indexer and compatible registry access. Reuse engine-specific indexes and results keyed by digest, platform, engine/version, configuration and advisory database revision. Separate package inventory caching from vulnerability matching; invalidate matching on feed updates. Do not assume a shared SBOM is equivalent to independent native inventories.

Run independent adapters concurrently within configurable CPU, memory, disk, network and concurrency budgets; queue under contention. Use cancellation, per-engine deadlines, bounded output and isolated least-privilege workers. Never launch privileged scanners automatically. No automatic external downloads. Expose partial results and progress, distinguish failed, timed out, unsupported, not selected and complete. Reconcile only compatible asset/component/advisory identities and preserve source evidence, scanner coverage and feed lineage. Non-detection is not contradiction unless comparable coverage is established. No consensus-based risk downgrade.

Benchmark cold/warm caches, single versus concurrent versus sequential scans, image sizes and package ecosystems. Record p50/p95 wall time, CPU seconds, peak memory, disk, network, coverage and accuracy. Target concurrent wall time near slowest engine under sufficient resources; no fixed speed claim before measurements. Test cancellation, cache invalidation, bounded resource use, partial failures and deterministic aggregation. Provide optional local Clair service deployment; review pinned Apache-2.0 license, dependencies, feeds and notices before redistribution.

## Isolated startup check

`krino engine-check` verifies that the current Krino executable and three
specific local tool builds can print their expected versions. This separate
command takes no workload or scanner arguments. It performs no acquisition,
inventory, advisory matching, service calls or consensus evaluation.
Clairctl startup checks the client only. A successful result carries no
claim about scan coverage or Clair service readiness.

### Reproduce on Linux amd64

Use a disposable unprivileged Debian-compatible environment. The measured
host had a two-CPU and 8 GiB cgroup v2 limit. It used Go 1.27.5, Python
3.12, /usr/bin/bwrap 0.12.0, /usr/bin/prlimit from util-linux 2.41.5,
procps /usr/bin/ps and the glibc amd64 loader with libc, libpthread and
libresolv. The kernel must support unprivileged user, mount, IPC, PID, UTS
and network namespaces. If nested isolation is denied, use a suitable
disposable VM. Keep security controls enabled. No host runtime socket,
database, registry credentials, root access or external service is needed.

The operator supplies a private directory containing the following regular
executable files. Use the exact upstream assets and check the distribution
digests in the [review record](third-party-integration-policy.md#local-startup-diagnostics--2026-12-12)
before extracting. Keep licenses with locally staged copies.

| File | Reviewed upstream asset | Executable SHA-256 |
|---|---|---|
| trivy | trivy_0.77.0_Linux-64bit.tar.gz | `ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37` |
| grype | grype_0.122.1_linux_amd64.tar.gz | `322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b` |
| clairctl | clairctl-linux-amd64 from v4.9.0 | `202ba386620bb8720631e34381fa24621536045ff898dd6d08a3b64ee3d52328` |

From the repository root with Go modules already available, set TOOLS to
the absolute operator-managed directory and use the following commands.

```sh
umask 077
CGO_ENABLED=0 make build
bin/krino engine-check --tools-dir "$TOOLS" --progress --rounds 2
python3 -B scripts/engine_startup.py "$TOOLS" --samples 5
```

The integration script requires two available slots for the parallel cases.
It tests incomplete installations, wrong file sizes, symlinks, expiry of a
wall deadline, reduced memory and temporary space, interruption while a
real sandbox is active, and verification that its launcher was reaped.
It alternates one and two slots and reports individual wall and CPU samples.
No mock engine output is used in this script. CI runs deterministic unit
and race checks without installing these optional tools. Re-run the real
script separately when changing pins or sandbox behavior.

### Controls and interpretation

- The default two slots are capped by GOMAXPROCS, visible cgroup v2 quotas,
  memory reservations and scratch space. Four fixed checks form one bounded
  batch. A failed check does not cancel siblings. A cancelled batch starts
  no further rounds. SIGINT or SIGTERM cancels the current batch.
- Each launcher enforces a 2 GiB process address-space ceiling and a default
  five CPU seconds per process via prlimit. Each sandbox gets a private
  1 MiB temporary filesystem. The default ten-second wall deadline includes
  local reads. Use ordinary local files, since blocking filesystem reads
  may delay cancellation. Output is limited to 8 KiB per stream and raw
  messages are never forwarded.
- The memory admission budget reserves 512 MiB for retained tool images
  and 192 MiB per slot for private staging in addition to address space.
  Process limits and admission estimates cannot guarantee a combined RSS
  cap. Use an enclosing cgroup for hard job containment. The scratch budget
  applies to writable temporary files inside the sandbox.
- Each invocation verifies external executable size and SHA-256 before
  staging the exact bytes into a read-only isolated filesystem. The native
  image comes from /proc/self/exe. The environment is cleared. Tools do
  not receive host credentials, network access, home directories or runtime
  sockets. Startup fails closed if the isolation helpers cannot run.
- Repeat rounds reuse immutable verified bytes within the process. They
  launch fresh children even when the previous check succeeded. Begin a new
  invocation after changing an installation. Neither scanner results nor
  feed data are cached here. OS page cache state is uncontrolled.
- JSON progress on stderr is optional. The stdout summary is in stable
  tool order. Only `version_verified` is a success. Investigate
  `unavailable`, `unreadable`, `invalid_executable`, `digest_mismatch` or
  `version_mismatch` against the pins. Check the host prerequisites for
  `unsupported` or `isolation_failed`. A failed, timed-out, cancelled or
  over-limit run gives a nonzero exit code.

## Offline regression feed maintenance

The versioned input is [feeds.json](../internal/advisoryfixture/feeds.json).
Both the private archive staging step and the compiled regression test use
this file. No feed URL, activation time or credentials come from a test
subject. The read-only private Actions job review-pins runs every six hours
and on manual dispatch from main. It writes a candidate into the private
job summary. It has no push, release, signing or deployment permission.

To reproduce the review from the repository root on Linux with Python
3.12 and curl, use a dedicated directory under a trusted parent.

```sh
umask 077
mkdir -p "$HOME/.cache/krino-fixture"
python3 -B scripts/feed_lock.py propose "$HOME/.cache/krino-fixture" > candidate.json
diff -u internal/advisoryfixture/feeds.json candidate.json
```

Only review output from a successful command. Check the two publishers,
scope, checksums, dates and release terms. Submit a validated change to
feeds.json via a private PR and require the full regression before merging.
The scheduled check does not install, commit or approve the candidate.
A publication race between registries must be retried after they converge.
If the job fails, preserve the current lock. A stale locked feed blocks
the comparison until a fresh candidate has passed review.

For disconnected reuse of already approved archive bytes, run
`python3 -B scripts/feed_lock.py stage "$HOME/.cache/krino-fixture"`
in the same populated directory. Each hit rechecks ownership, mode,
size and SHA-256. A missing archive requires the approved HTTPS service.
Untrusted or corrupt files fail closed. Archive files are 0400 in a 0700
directory. Retain old revisions only according to the operator's storage
policy. Never share this cache with another account or writable worker.
The CI container consumes database mounts read-only. CI staging is ephemeral.

### Admission and evidence storage on Linux

RunAdaptive checks the caller's ceiling against GOMAXPROCS, CPU quota,
cgroup v2 memory headroom and free temporary storage. It samples Linux
I/O pressure at admission and serializes work when the ten-second stall
average reaches 10 percent, when capacity telemetry is incomplete, or
when input size is at most 1 MiB. These are conservative starting points.
The measured 159-byte records justify avoiding parallel overhead on those
cases. No crossover has been established for large or heterogeneous inputs.
Actual per-task reservations still govern admission and the runtime must
enforce the hard limits. A pressure change during a batch does not preempt
work already admitted.

The optional Store retains at most one batch of completed evidence,
16 entries with a maximum of 1 MiB per entry. Use a different 0700 directory
and key per trust scope under a trusted local parent. Supply a random
256-bit key and monotonic revocation generation from outside the cache.
Include the build, profile and policy revisions in the version and
configuration identities. The validity deadline must be the earliest
authorized feed or policy expiration. Authenticate the feeds first.
A digest or deadline change invalidates hits. Errors in authentication,
storage or freshness block success. On revocation, advance the externally
trusted generation and use Invalidate before reuse. A local file deletion
alone cannot prevent restoration of an older valid ciphertext.

The regression uses a disposable key to verify reopening across store
instances. Production secret storage, multi-host locking, independent
signatures, filesystem quotas and cross-machine rollback protection remain
outside this test. No cache keys, evidence bodies or feed data are uploaded.
