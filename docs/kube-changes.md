# Review one Kubernetes change

Start with the exact rendered workload from a repository you can review. Remove confidential data before upload. Keep the authorized original in private source control. A rendered file may include credentials even if the console never displays them.

## Choose the change

Use one JSON or YAML object up to 256 KiB. Supported resources are v1 Pod, apps/v1 Deployment, StatefulSet, DaemonSet and ReplicaSet, and batch/v1 Job and CronJob. For Helm or Kustomize, render the intended environment with approved tooling first. The preview never runs plugins or reads a kubeconfig.

- Specify metadata.name and metadata.namespace. Use unique names for containers and init containers. Quote ambiguous YAML scalars. Aliases, merges and multiple documents are unsupported.
- Choose a container pinned by a fully qualified image repository and SHA-256 digest. A tag does not preserve which bytes would be restored.
- Supply a new SHA-256 digest from the same repository, request Linux hardening, or do both. Verify candidate provenance and platform separately. The preview does not retrieve the image.
- Review the impact, proposed edits and reverse edits. A source proposal provides no authority to construct or deploy a candidate.

Hardening disables privileged mode and privilege escalation, requires non-root execution, drops all Linux capabilities and proposes the runtime default seccomp profile where no specific restriction exists. It preserves custom profiles and unrelated settings. An explicit effective UID of zero requires manual review. Test volume access, privileged port bindings, health probes and startup under the proposed user. Refer to the [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) for the full restricted controls. This subset cannot certify compliance.

## Review and recovery contract

`kube.PreviewChange(manifest, container, digest, harden)` returns a ChangeReview containing the SHA-256 of the exact source bytes, candidate JSON and review record. The proposal hash covers Go encoding/json output with proposal_sha256 empty. Hashes identify inputs and outputs. They are not signatures. Never trust a client-supplied approval or a digest on its own.

Use `kube.RenderCandidate(original, review)` in the private review environment to recompute and compare the entire proposal. It returns a complete JSON document and must be handled as confidentially as the original. Keep the source, proposal and independently authorized decision together. The console can review changes without exporting the entire document.

Both RFC 6902 operation lists include tests for the object, namespace, container position and image. They are for **offline comparison on the exact reviewed input**. Missing fields cannot be guarded by a JSON Patch test. Never send these lists directly to a live cluster. Reject source or candidate drift and regenerate the review. Preserve the original document to recover comments and formatting. Use approved source changes to update the owning chart, overlay or controller. Re-render and compare the result before staging.

For separately authorized staging, check admission and schema dry runs, image signatures, restart behavior, readiness, service transactions and new findings on the actual digest. Halt promotion on error. Before reverting, review which permissions or image weaknesses could return. Verify the recovered source, application and findings with fresh evidence. This workflow does not grant recovery authority or change a running workload.

## Inventory coverage

The existing read-only integration collects Namespace, ReplicaSet and Job records under the existing permission model. The new records use a reduced projection that excludes last-applied annotations, literal environment values, command arguments and status. Keep all inventory private. Other resources can contain sensitive configuration. Inventory exports are for assessment replay only.

Network policy coverage is opt-in with `--include-network-policies` on the existing authorized cluster workflow, or `integrate.CollectWithPolicies` in Go. It needs separate authorization to list networking.k8s.io NetworkPolicy resources. No generated grants change. A denied, malformed or duplicate list leaves policy coverage unknown and records a gap. Successful selector matches describe policy selection, without proving enforcement, allowed flows or CNI behavior. No policy objects or counters mean no evidence of protection.

## Development tests

Run `go test ./pkg/kube ./pkg/integrate`. With the pinned Kustomize 5.8.3 from scripts/dependency_checks.sh on PATH, use `KRINO_TEST_KUSTOMIZE=1 go test -count=1 -run '^TestKustomizeReviewRoundTrip$' ./pkg/kube`. The offline test renders a local Deployment both ways and checks failed preconditions on the wrong digest. A separate TLS fixture covers read-only collection, redaction, optional policy access and replay. Neither test qualifies admission, live rollout, recovery in a cluster or administrator approval.

## Edit Helm or Kustomize source

Open **My assessments → Project review → Kubernetes** with an analyst session. Select the authorized original workload and preview the change. Expand **Edit Helm values or Kustomize source** in the result. Select the original owner file from the same approved revision and confirm it is sanitized. Choose **Review source**, inspect the proposed edit, then **Save source draft**. Keep the ZIP private. It contains the entire edited owner file and a review with hashes. The original files remain unchanged.

Use a simple original name such as `deployment.yaml`, with no path or traversal. Owner files are limited to 128 KiB. The rendered workload and each comparison file can be up to 256 KiB each. Keep signed staging receipt review separate.

### Kustomize

Use `kustomization.yaml` or `kustomization.yml` with one local resource named exactly like the selected workload. Save as block YAML ending in a newline. Example for a change to `deployment.yaml` in the same directory

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - deployment.yaml
```

Krino appends a targeted JSON patch to the owner file. The patch tests the resource identity, container and image before editing the selected image or security settings. A different base, another resource, generators, plugins, remote paths and existing transformations require separate review. No directories or URLs are loaded by the processor.

### Helm

Start with one workload rendered from the authorized release and an image-only change. Use `values.yaml`, `values.yml` or `values.json`. Supply a top-level `image` string pinned to the exact repository and digest or a mapping like this one, replacing the illustrative digest with the actual original

```yaml
image:
  repository: registry.example/team/web
  digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

Only the unique digest token changes. Unrelated fields and comments stay intact. A separate tag, ambiguous image values, duplicate use of the image in this workload and template expressions require manual review. Chart templates, dependencies and hooks are never executed by the processor. A matching value alone cannot prove the chart uses it or that other workloads are unaffected.

### Verify the proposed and reverse changes

1. In an approved offline review environment, copy the draft over the owner in a disposable checkout. Render the same application with the same pinned renderer, chart, inputs and namespace. Restore the original owner and render again. Keep the original input and both results.
2. In the console, leave the original workload and original owner selected. Expand **Compare rendered workloads**. Supply the candidate workload and optionally the recovered workload. Confirm authorization again and choose **Review source**.
3. Krino compares the entire parsed candidate to its computed change and the recovered object to the original. It allows formatting or key order differences. An unexpected field, container, version or security change stops the comparison. A matching result records hashes of the supplied files. It cannot establish who produced them, verify a repository revision or demonstrate a running recovery.
4. Save the source review with the original revision, chart and renderer fingerprints. Before submitting a GitOps change through the usual protected branch review, compare **all** chart outputs, enforce repository ownership and validate the exact change through the separately authorized staging process. Reversal restores the original file from source control after recovery approval.

The analyst-only `POST /local/project` route accepts the existing authorized `kubernetes` request with exact file hashes. For owner review include the original manifest, the owner under a supported filename and optional rendered documents named `candidate.rendered.yaml` and `recovered.rendered.yaml`. Recovery requires a candidate. A successful response adds `owner`, including the byte edit, draft digest and linked proposal fingerprint. Recompute the draft against the original bytes and verify its digest before use. A document fingerprint grants no permissions.

Run `go test ./pkg/kube ./cmd/krino-local -run 'TestOwnerReview|TestManifestOwnerRoute'` for source and authorization regressions. With the pinned binaries from `scripts/dependency_checks.sh`, use `KRINO_TEST_KUSTOMIZE=1 KRINO_TEST_HELM=1 go test -count=1 -run '^TestOwnerRenderers$' ./pkg/kube` to render controlled original, candidate and recovered fixtures. The authenticated browser check exercises draft ZIP integrity and comparison against supplied fixtures. None of these checks establishes live deployment or approval.
