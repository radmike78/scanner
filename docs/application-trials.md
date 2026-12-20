# Run a disposable remediation trial

**Remediation → Run a controlled remediation trial** is available to local
analysts and reviewers. The standard demo stays small and shows a disconnected
state until an operator attaches an exercise worker. By default this worker runs the
fixed examples below. Operators can also preload a [reviewed offline dependency job](project-resolve.md). It cannot take uploaded projects, commands, registry
credentials, Kubernetes contexts or external targets.

| Selection | Actual exercise | Limit |
|---|---|---|
| Java | Resolve a direct and managed transitive change with Maven Resolver, compile and reproduce the candidate JAR, check a broken control and restore the baseline | Fixed ledger and local artifacts. No general Gradle build |
| Node.js | Regenerate the npm lock, install a workspace offline, exercise four totals and repeat after restart and recovery | Pinned local packages only. Broken checkout must enter quarantine |
| Python | Use pip to resolve and install an exact PEP 621 graph, check installed bytes, trust roots and four request transactions | Seven pinned wheels. No external traffic. Restoring the baseline restores two withdrawn roots |
| Kubernetes | Stage and recover a disposable canary against a local API test double, including dry runs and signed results | No live cluster or actual scheduler. See [separate staging](kube-rollout.md) |

## Operate the console

1. As an analyst, choose one trial. Review the exact changes and select **Request trial**.
2. Use a separate browser profile with the private reviewer key from
   `./quickstart.sh reviewer`. Open the same panel, then **Refresh trial**.
   Check the selected trial and worker before choosing **Approve trial and recovery**
   or **Reject** within ten minutes. This limited exercise includes restoration
   of a disposable baseline. Live staging requires separate permits.
3. Monitor the state. Cancellation stops the process group. A cancelled or failed
   attempt supplies no recovery or vulnerability assurance. After interrupted
   execution stop the disposable worker to reclaim any temporary storage.
4. Expand the result rows to compare versions, artifact and lock fingerprints.
   The broken checkout choices deliberately fail. Successful trials stay on
   security hold. A temporary directory is discarded when the trial finishes.
   No tested artifact can be promoted.
5. Under **Evidence and worker identity**, save the record. Only a reviewer
   can clear a finished trial. Export before clearing, restarting or stopping.
   The single in-memory slot contains an immutable request and decisions for
   this run. Export the signed receipt to your protected evidence store for
   retention. There is no durable execution queue in this optional profile.

## Provision the optional worker on Linux amd64

Keep using [the normal demo](evaluation-readiness.md) for exploration without
a toolchain. For offline execution provide a separately approved rootless
Podman runtime image by full local image ID. Use a dedicated non-production
account. Require an empty entrypoint or the reviewed worker entrypoint, no
volumes, no on-build commands, no credentials or inherited service settings.
Provide Python 3.11 or later with pip, OpenSSL 3, libseccomp.so.2, a complete
JDK 21 and Node 24 with standalone npm 11. Make the tools accessible to UID
70 via PATH. Include the following read-only directories in that image.

* `/opt/krino/apache-maven-3.9.11` with the exact library set in [Java projects](java-projects.md)
* `/opt/krino/wheels` with only the [seven pinned wheels](pep621.md) in
  deploy/automation/image/provider.py

Use a clean trusted checkout, Go matching go.mod with its verified module cache,
Git, Bash, tar and rootless Podman. Prepare those inputs on the connected side
under the site's supply chain policy. The worker assembly uses the local cache
and preloaded base only. It never fetches missing packages. It reads committed
files and rejects a changed source revision at launch.

```sh
./quickstart.sh doctor
./scripts/build_trial_worker.sh "$APPROVED_LOCAL_BASE_ID"
./quickstart.sh demo --trial-image "$BUILT_WORKER_ID"
./quickstart.sh status
podman logs krino-eval-trial
```

Use the ID printed by the build command. Budget two CPUs, 1.5 GiB of memory
and 384 MiB of temporary storage for the additional worker. It uses no external
network, a read-only filesystem, dropped capabilities and a dedicated local
socket volume shared only with the processor. Use the same image pin on each
start. Save the observer fingerprint printed in the worker log independently
of the browser. Verify downloaded records before use.

```sh
python3 -IB scripts/verify_exercise.py "$RECORD" --pin "$OBSERVER_SHA256"
./quickstart.sh stop
```

The observer signs the decision history and result using a fresh Ed25519
key per worker lifetime. Verification authenticates the worker record
relative to that key. It does not independently authenticate the people
using the two local credentials, establish vulnerability closure or grant
production trust. Never share the local browser keys. Remove operator-owned
base and worker images separately according to retention policy.

## Private interface

The local browser calls GET or POST /local/exercise with existing origin,
session and intent protections. The processor verifies the local role and
forwards only a scoped actor fingerprint and the closed operation. Each
POST carries the current 64-hex ticket with one operation. An analyst can
request a fixed example. A reviewer can approve, reject or clear. Either
can cancel a pending or running trial. A new request rotates the ticket.
Approval replays return 409. Invalid fields and roles are rejected. No
worker connection returns 503. The result is a signed envelope with the
source revision, worker identity, example, timestamps, actor references
and, for completed trials, the actual child output. A connected worker's
signature is checked again against the separately recorded operator pin
when verifying the export.
