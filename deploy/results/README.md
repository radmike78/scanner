# Isolated offline import

This optional, single-use Job reads the [saved results exchange](../../docs/unified-reporting.md#import-saved-scanner-results).
It has no server, registry client, scanner subprocess or management endpoint.
It does not install or change the operator.

## Disposable local acceptance

From the repository root, use a dedicated non-root Linux account, the Go
toolchain in go.mod, preloaded locked modules, Python 3, GNU coreutils and
rootless Podman with cgroup v2 and delegated CPU, memory and PID controllers.

```sh
GOPROXY=off scripts/test_result_import.sh podman
```

The script builds a temporary scratch image from a static binary and uses
private synthetic input and output directories. It compares complete and
incomplete snapshots byte for byte with the host CLI, checks the output mode
and rejects a mismatched manifest. The disposable directories can be
relabeled on SELinux hosts. The private Worker isolation workflow runs the
Docker variant automatically. Its manual main-only Podman job requires the
[protected runner setup](../integrity/README.md) and also runs the integrity
test. Use an ephemeral runner without production data or credentials.

## Kubernetes and OpenShift acceptance

1. An administrator must prepare an isolated namespace named `krino-results`,
   restricted admission, an enforcing NetworkPolicy CNI and an approved
   private Krino CLI image with the standard entrypoint and a numeric
   non-root default UID. Verify provenance and the digest before use.
   Use node-managed image pulls. Never put credentials into a report.
2. Provide separate bounded, private PVCs named `krino-result-input` and
   `krino-result-output`. Stage only `results.json` on the read-only input.
   Keep output empty and writable exclusively by the assigned identity.
   Verify hard-link and sync support, SELinux labels, quota, encryption and
   access by the assigned non-root UID. Arrange owner-only extraction of
   the mode 0600 snapshot. Do not grant elevated privileges to fix storage.
3. With Kustomize v5.8.3 and the reviewed digest in `KRINO_DIGEST`, render
   the selected overlay locally. No image is published by these commands.

```sh
scripts/render_results.sh kubernetes "$KRINO_DIGEST" > results-kubernetes.yaml
scripts/render_results.sh openshift "$KRINO_DIGEST" > results-openshift.yaml
```

4. Review and dry-run the selected resources against the test cluster.
   Establish the tokenless service account and deny-all policy before the
   Job. Check for additive network grants or injected sidecars. Verify
   actual network isolation, restricted-v2 admission on OpenShift, arbitrary
   non-root UID, read-only root, dropped capabilities, RuntimeDefault
   seccomp and enforced limits. The Job has no retries and a 120 s deadline.
5. Use a fresh output claim per case. The first asset alone must succeed.
   The full synthetic fixture must report three gaps and fail after writing
   `snapshot.json`. A mismatched manifest must fail without a snapshot.
   Inspect exit status, file mode and bytes before accepting evidence.
   Treat interruptions or unexpected errors as failed jobs. Capture events
   before the five-minute finished-Job TTL. Remove test resources, claims
   and retained volumes according to the site's data retention policy.

Rendering and Docker checks cannot establish live cluster or Podman behavior.

## Helm rendering for the offline import Job

The local chart reads the same ServiceAccount, NetworkPolicy and Job as
Kustomize. It has no subcharts or hooks. There is no published chart or
image. Only use an independently reviewed, patched Helm toolchain in an
isolated environment with plugins disabled and no cluster credentials.
Select exactly one platform and the existing dedicated namespace.
The examples render local files only.

```sh
umask 077
helm template krino-results deploy/results --namespace krino-results \
  --set platform=openshift > controls.yaml
```

Have the namespace administrator apply the controls and confirm network
enforcement and token isolation first. Confirm the approved image digest
and exclusive private input and empty output claims. Then render the Job
with the same controls for the administrator to review.

```sh
helm template krino-results deploy/results --namespace krino-results \
  --set platform=openshift --set runJob=true \
  --set-string digest="$KRINO_DIGEST" > import.yaml
```

For restricted Kubernetes use `platform=kubernetes` in both steps. Never
switch to the Kubernetes setting to avoid an OpenShift admission failure.
Treat the Job as single use. Do not automatically redeploy it during GitOps
resync, upgrade or rollback. A completed Job can disappear after its TTL.
Preserve the original report, output, exit status, manifests and digest
before removing any disposable volume. For a retry, review the previous
attempt and use a fresh output volume. Do not loosen the SCC or grant
volume-management permissions to this service account.

With reviewed Helm and Kustomize on PATH, `scripts/test_results_chart.sh`
compares the parsed objects for both platforms, checks the controls-only
default, checks the pod security settings and rejects invalid digests,
unexpected values, namespace changes and ambiguous activation. The dummy
digest in the test must never be deployed. Live admission, storage,
isolation, arbitrary UID and recovery tests still require the target lab.
