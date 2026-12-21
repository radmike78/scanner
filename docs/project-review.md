# Review project changes

In the [local evaluation](evaluation-readiness.md), sign in as an analyst. Open **My assessments → Project review**. A compatible registry finding can also prefill the package and version. Choose only authorized, sanitized inputs. Keep secrets and proprietary code out of examples.

1. Choose **Find manifests in a folder** or pick a project type. Select the original files together. Use the relative name fields for modules and workspace paths. The processor treats each name as a label and never opens it as a path.
2. Enter exact installed and proposed versions for each change. Use the appropriate support channel and platform. Never treat the first historical fix as proof of vendor support.
3. Confirm permission and choose **Review changes**. Examine any holds first. Expand source changes to see input and candidate fingerprints and byte offsets. A changed form discards the prior result.
4. Use **Draft files** to save edited copies when available. Keep holds with the review. Use [Prepare offline resolution](project-resolve.md) to create a private worker job on supported current reviews. Save the JSON locally. Have the isolated worker operator verify source identities, approved changes, compatible solver artifacts and research freshness through a separate authenticated channel. A preview grants no permissions.

| Inputs | Supported operation | Limits and procedure |
|---|---|---|
| Maven or Gradle | Coordinate reviewed module, managed and direct edits. Compare offline resolution inventories and verify supported Gradle lock imports. | [Java](java-projects.md) |
| Node.js | Check npm workspaces or supported single-manifest pnpm and Yarn Classic projects. Generate the native lock offline after approval. | [Node.js](node-projects.md) |
| Linux | Preview a pinned base or exact distribution updates. Compare supplied transactions. | [Container recipes](linux-projects.md) |
| Python | Review exact pins or [bounded ranges](pep621.md#raise-a-minimum-within-a-compatibility-range) against a full hash lock, including direct and transitive constraints. Plain exact pins support preview. | [Python build and recovery](image-qualification.md) |

## Try a local example

Save the following inert declaration as build.gradle. In Java review enter org.example:client, 1.0.0 and 1.0.1. These are illustrative versions. The review should show one file. Changing the current version to 1.2.0 should hold the review.

```groovy
dependencies {
  implementation 'org.example:client:1.0.0'
}
```

## Local API and trust boundaries

The existing session, role, same-origin and local intent protections apply to POST /local/project. Only the local analyst can submit. The browser sends JSON with kind (maven, npm, linux or pypi), authorized (true), files (logical name to standard base64), hashes (same keys to lowercase SHA-256 of original bytes), and targets (package to a pair of existing and proposed versions). Requests allow at most 32 files, 32 targets, 1 MiB total source and 2 MiB encoded request. Narrower per-format limits apply.

Success returns input fingerprints, requested transitions, coordinated file edits, checks and any holds. Supported single-module Maven responses include original and candidate resolver requests. Lock-only npm transitions may have no file edits. For current research, matches list only positive evidence of affected exact versions and conflicts. Missing, stale or partial coverage cannot authorize construction. The API rejects unauthorized roles, malformed input, conflicting projects and busy workers with HTTP 403, 400, 422 and 429 respectively.

The processor holds submitted files in memory for a single request. It never executes their contents. Private proposal exports contain package identities and hashes. Store them with restricted permissions. Independent reports, approved dependency sources and signed build decisions remain separate. Automatic publishing and deployment remain disabled. The evaluation does not yet construct arbitrary Java, npm or Linux application images from this view.

## Review application and Kubernetes settings

Choose **Kubernetes · workload and AI security** for [workload checks](workload-posture.md). Review the original, then expand **Preview a workload change** for [image and container settings](kube-changes.md). Use **Application · response headers** for [offline HTTP checks](application-headers.md). In **Remediation** the [campaign report](fleet-export.md) summarizes matching tasks including those beyond the current page.

The same authenticated API accepts kind kubernetes or headers with one sanitized input, matching digest and authorization flag. Omit package targets. Kubernetes accepts optional container plus digest and/or harden. A proposed change returns original, change and candidate projections bound to the submitted file. A hold preserves findings and withholds patches. Headers returns one filtered report. Neither option creates a signed workload identity, contacts an application or changes a deployment.
