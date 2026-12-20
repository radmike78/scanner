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
