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

Krino appends a targeted JSON patch to the owner file. The patch tests the resource identity, container and image before editing the selected image or security settings. An overlay with up to 32 distinct local filenames also works when both the proposed and recovered workload renders are supplied. The selected resource must be present exactly once. Render and review all outputs separately. A different base, generators, plugins, remote paths and existing transformations require separate review. No directories or URLs are loaded by the processor.

### Helm

Start with one workload rendered from the authorized release and an image-only change. Use `values.yaml`, `values.yml` or `values.json`. Supply a top-level `image` string pinned to the exact repository and digest or a mapping like this one, replacing the illustrative digest with the actual original

```yaml
image:
  repository: registry.example/team/web
  digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

With both workload renders, the image can also be nested one or two mapping keys below the root. For example, use a component’s own image values. Only the unique digest token changes. Unrelated fields and comments stay intact. A separate tag, ambiguous image values, duplicate use of the image in this workload and template expressions require manual review. Chart templates, dependencies and hooks are never executed by the processor. A matching value alone cannot prove the chart uses it or that other workloads are unaffected.

### Verify the proposed and reverse changes

1. In an approved offline review environment, copy the draft over the owner in a disposable checkout. Render the same application with the same pinned renderer, chart, inputs and namespace. Restore the original owner and render again. Keep the original input and both results.
2. In the console, leave the original workload and original owner selected. Expand **Compare rendered workloads**. Supply the candidate workload and optionally the recovered workload. Confirm authorization again and choose **Review source**.
3. Krino compares the entire parsed candidate to its computed change and the recovered object to the original. It allows formatting or key order differences. An unexpected field, container, version or security change stops the comparison. A matching result records hashes of the supplied files. It cannot establish who produced them, verify a repository revision or demonstrate a running recovery.
4. Save the source review with the original revision, chart and renderer fingerprints. Before submitting a GitOps change through the usual protected branch review, compare **all** chart outputs, enforce repository ownership and validate the exact change through the separately authorized staging process. Reversal restores the original file from source control after recovery approval.

The analyst-only `POST /local/project` route accepts the existing authorized `kubernetes` request with exact file hashes. For owner review include the original manifest, the owner under a supported filename and optional rendered documents named `candidate.rendered.yaml` and `recovered.rendered.yaml`. Recovery requires a candidate. A successful response adds `owner`, including the byte edit, draft digest and linked proposal fingerprint. Recompute the draft against the original bytes and verify its digest before use. A document fingerprint grants no permissions.

Run `go test ./pkg/kube ./cmd/krino-local -run 'TestOwnerReview|TestManifestOwnerRoute'` for source and authorization regressions. With the pinned binaries from `scripts/dependency_checks.sh`, use `KRINO_TEST_KUSTOMIZE=1 KRINO_TEST_HELM=1 go test -count=1 -run '^TestOwnerRenderers$' ./pkg/kube` to render controlled original, candidate and recovered fixtures. The authenticated browser check exercises draft ZIP integrity and comparison against supplied fixtures. None of these checks establishes live deployment or approval.

## Review network or service account access

Open a workload in **Project review → Kubernetes**, then expand **Review network or service account access**. Choose one exact JSON policy source, plus related sanitized JSON or YAML documents from the same namespace. The edit preserves unrelated source bytes. Containers sharing the same selector or service account can be affected.

* **NetworkPolicy**. The target must select the workload's Pod template using nonempty match labels. Require an explicit policy type for the selected direction. Only a single empty rule `{}` can be removed from the chosen ingress or egress list. Retaining the explicit direction avoids accidentally disabling isolation when removing the last rule. Include other NetworkPolicies to count remaining empty rules selecting the same workload. A zero count cannot establish isolation. Other rules can still allow traffic. Test both permitted and blocked connections with the actual network provider, including DNS and health probes.
* **RoleBinding**. Select a namespaced binding containing explicit in-namespace ServiceAccount subjects and supply its referenced Role. The permission check requires a sensitive rule. Krino removes the workload account from that binding and leaves the shared Role untouched. Include overlapping bindings and their Roles to compare the number of granted rules. Other bindings, cluster-wide access, group membership and admission can affect actual permissions. Review required API transactions for every workload using the account before requesting staging.

Confirm permission, choose **Compare permissions**, inspect impact and reversal, then **Save policy draft**. Only supplied declarations are compared. These results cannot authorize enforcement or provide a compliance verdict. The analyst-only project API accepts `kube-policy-ingress`, `kube-policy-egress` or `kube-policy-access` as the request kind. Provide `workload.yaml`, `policy.json` and up to 14 related documents with their exact file hashes. The response contains the removed span, source and candidate fingerprints and the decision inputs. Names, fields and policy choices that do not match the authorized scope fail closed.

## Prepare a GitOps review

After reviewing a Helm, Kustomize or policy draft choose **Prepare a GitOps review**. Supply the original checkout's full commit hash and the repository-relative path ending with the selected filename. Use UTF-8 text with LF endings and a final newline. The browser verifies the edit against the selected bytes, then builds a private ZIP with two Git patches and a review record including the commit, path and SHA-256 hashes. **Both patches contain full file content.** Keep the archive out of logs and public issue trackers.

From the root of a clean, disposable checkout, verify the commit against the protected repository. Check the path is an ordinary tracked file, without symlinks, and independently verify each hash against the review record. Set the variables below from the reviewed record and the private extracted archive's absolute path.

```sh
set -eu
test "$(git rev-parse HEAD)" = "$BASE_COMMIT"
test -z "$(git status --porcelain)"
git ls-files --error-unmatch -- "$FILE"
sha256sum "$FILE" "$REVIEW/forward.patch" "$REVIEW/reverse.patch"
git apply --check --index "$REVIEW/forward.patch"
git apply --index "$REVIEW/forward.patch"
sha256sum "$FILE"
git diff --cached -- "$FILE"
git apply --check --index "$REVIEW/reverse.patch"
git apply --index "$REVIEW/reverse.patch"
test -z "$(git status --porcelain)"
sha256sum "$FILE"
```

Compare the candidate to the recorded hash and check that reversal restores the exact original bytes. Reject drift and regenerate the review. The commit and path are analyst-provided. The service never fetches, commits, pushes or deploys the files. Use protected ownership checks, render verification, admission dry-run, tests and separate staging and recovery approvals. Reversal can restore unrestricted traffic or sensitive access.

Run `go test ./pkg/kube ./cmd/krino-local -run 'TestReversiblePolicy|TestRefuseUnisolated|TestPolicyEditAccess|TestRenderBoundOwner'` and `python3 -B -m unittest scripts.test_gitops` for scoped edits, authorization, source binding and Git round trips. The Chromium controls are exercised with `KRINO_TEST_FLEET_BROWSER=1 python3 -B -m unittest scripts.test_cluster_console`.

## Require operator-attested GitOps ownership

An operator may pre-register exact Git blob ownership with the [local relay](cluster-relay.md). Verify the owner under the repository's protected review policy. Resolve the approved immutable commit in a trusted checkout. Compare the SHA-256 of the actual repository blob with the selected local file. Check that the entry is a regular file. For example, using already reviewed values in `REV` and `FILE` run `git ls-tree "$REV" -- "$FILE"` and `git show "$REV:$FILE" | sha256sum` with pipeline failure checking. Do not register symlinks or submodules.

Set a top-level `ownership` array in the private policy, with up to 128 unambiguous entries. Each entry includes the following fields.

* `tenant` must be `local`. Use DNS labels for `repository` and `owner`. Assign a distinct repository alias for each registered repository. Do not enter a URL or credential.
* `base_commit` is the full lowercase 40 or 64 digit Git object ID. `path` is the repository-relative path including filename. `source` is the 64 digit lowercase SHA-256 of its exact file bytes.
* `issued` and `expires` are integer Unix seconds with a positive lifetime of at most 30 days. Refresh the operator policy to renew or revoke claims.

Enter the alias in **Prepare a GitOps review** to require an owner match. Leaving it blank generates an unverified draft. The analyst sends `action=ownership`, `authorized=true`, `repository` and `identity` to the local inventory API. Identity is the lowercase SHA-256 of the strings `krino/git-owner/v1`, `local`, alias, commit, path and source digest joined with LF and no trailing newline. A matching current record is signed with a fresh challenge and verified by the pinned processor. The private ZIP retains the signed record under `review.json` → `attestation.record`. Verify the record against the trusted relay fingerprint and compare every source field before relying on it. It attests to the operator's attribution only. The patch and approval of any change remain separate. The relay never fetches, commits or pushes to the repository.

## Trace service account permissions

An analyst can open **Trace service account permissions** on the original workload review. This is an offline check. It needs no kubeconfig, token, cluster role or additional discovery permission.

1. Use a workload with an explicit namespace. Collect sanitized resources from the same authorized cluster and point in time. Include the matching v1 ServiceAccount, each relevant RBAC v1 RoleBinding or ClusterRoleBinding and its Role or ClusterRole. Keep namespaced documents in the workload namespace. Omit credentials, Secrets and unrelated confidential metadata.
2. Select up to 15 JSON or YAML files, one resource per file, up to 256 KiB each and 768 KiB combined. Include any matching historical access decisions as described below. Confirm permission and select **Trace permissions**.
3. Review the workload token setting and any explicit projected token mount. If the application needs no API access, test disabling automatic mounting and removing unneeded projections in staging. Check application startup, health and dependent calls. Restore the prior approved manifest if the application requires its identity.
4. Expand each sensitive operation to review the binding paths, selected authorization decision, possible harm and corrective action. A restricted grant applies only to named objects. Listing and watching under such a grant require an appropriate field selector. Resolve missing roles and conflicting evidence before narrowing access. Check every path again after making a proposed change.
5. **Save access review** exports the report and SHA-256 fingerprints. The original workload is keyed as `workload.yaml` and supporting files as `context-0.yaml` onward in selection order. Protect the export because it identifies workloads, identities, roles and bindings. Changing files or withdrawing consent clears results.

The local analyst `project` endpoint accepts `kind=kube-policy-grants`, `authorized=true`, a base64 `files` map and the matching lowercase SHA-256 `hashes` map. It returns a review without storing files or dispatching work. A bad fingerprint fails before evaluation. Unsupported or conflicting record shapes return HTTP 422. Lists, aggregated ClusterRoles, non-resource rules and duplicate objects require separate review.

### Optional access observations

Attach a previously captured `authorization.k8s.io/v1` SubjectAccessReview result only if authorized. The user must be `system:serviceaccount:<namespace>:<account>`, and the groups must be exactly `system:authenticated`, `system:serviceaccounts` and `system:serviceaccounts:<namespace>`. Supply one record per resource operation, with no object name, selector, UID or extra identity attributes. Use the workload namespace for namespaced operations and omit it for cluster operations. The resource version field in the request may be omitted or set to v1. For example, a matching Secret read decision uses verb `get`, resource `secrets` and the core API group.

The review covers selected operations on Secrets, ConfigMaps, workloads, service account tokens, RBAC resources, node proxies, namespaces and identity delegation. It resolves service account subjects, canonical usernames and the three built-in groups above. It does not extrapolate to other namespaces, custom groups, omitted grants, admission decisions or other authorizers. An explicit denial conflicting with an unrestricted rule for that operation is highlighted. An incomplete evaluation, no opinion, a missing observation or a missing path leaves access uncertain. Historical observations are unsigned inputs and cannot establish current runtime access or prove compliance. See [Kubernetes RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) and [service accounts](https://kubernetes.io/docs/concepts/security/service-accounts/).
