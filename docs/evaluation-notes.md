# Evaluation changes since PR 105

Use the [evaluation procedure](evaluation-readiness.md) and the same login and
roles. This development tree has no production release approval.

## Project and inventory evaluation

Start with the [installation procedure](evaluation-readiness.md). Select the exact reviewed revision before starting the local services. An installation from a Git bundle requires a Git clone of the bundle because the launcher builds from the committed tree.

1. Open **My assessments → Kubernetes**. Add a [sanitized runtime export](kube-inventory.md). Select a cluster and namespace, then inspect the running image and any authorized report for that exact digest. A missing association means coverage is unknown.
2. In **Project review**, choose an application folder and inspect the suggested manifests. Enter proposed versions and review holds. Keep the original files unchanged. **Draft files** includes a private review and edited copies.
3. If a current review allows it, [prepare a private job](project-resolve.md) locally. The operator must approve the package set, pin the job and attach it to the offline worker. Authenticated analysts request resolution and separate reviewers approve, reject or cancel it under **Remediation**. Save the evidence and compare the application files before any separate build.
4. For compatible images without sources, operators can [rebase reviewed OCI archives](image-only.md). The output remains on hold. The [recovery procedure](evaluation-recovery.md) separately stages signed database backups for isolated restore checks.
5. In **Remediation**, review deadlines, exceptions and assessment dates before exporting a [filtered campaign report](fleet-export.md). Opening a report makes no changes to ownership, exceptions or deadlines.

These are engineering workflows. The demo runs without customer systems. Live scanning still needs approved scanner data, credentials scoped to the selected repositories and separately authorized acquisition. An offline dependency resolution does not run or test customer code.

## Analyst workflow

1. Start with a finding or open [Project review](project-review.md). Compare exact inputs for [Java](java-projects.md), [npm](node-projects.md), [Python](pep621.md) or [Linux images](linux-projects.md). Resolve dependencies only in the separately authorized workspace. An edit proposal can still fail resolution, build or testing.
2. Review [workload settings and AI indicators](workload-posture.md) or [response headers](application-headers.md). These checks use supplied configuration. They do not send network probes, execute models or certify compliance.
   Compare [signed AI test results](ai-trials.md) separately from workload settings.
3. Compare [Kubernetes changes and recovery risks](kube-changes.md) before exporting a patch. No change is applied to a cluster.
4. Filter the [campaign report](fleet-export.md) to the owner or deadline of interest. Keep the scope with each export.

## Administrator workflow

The worker can declare a [feed origin](approved-images.md#inspect-approved-feeds).
Registry operators can configure a [pinned token service](registry-profiles.md#pinned-registry-token-service).
Managed identity administrators can [require a current directory group](identity-review.md).
Disconnected operators can [verify a signed private package at both sites](offline-delivery.md).
These options require explicit configuration. Existing sign-in and approval
requirements still apply.

See the [implementation matrix](feature-completion.md) for tested boundaries,
remaining integration work and separate qualification criteria.

## Execution and evidence review

Start with `./quickstart.sh demo` for the existing sample dashboard. To run
[controlled trials](application-trials.md), follow the optional worker installation
on that page. Install the separately reviewed toolchain before launching the
profile. Run a trial on the Remediation page with the two local roles. The
examples use disposable projects and produce signed observations. They never
build from an uploaded customer project or authorize a production release.

The same workspace can now verify a [signed staging result](kube-rollout.md#compare-a-receipt-in-the-console)
and [schedule multiple local tasks](fleet-export.md#set-deadlines). See the
[feature register](feature-completion.md) for execution limits and qualification
status. The release has no new production approvals.
