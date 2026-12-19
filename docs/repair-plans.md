# Review a proposed repair

Follow [the registry workflow](contextual-review.md) to a component and advisory. **Recommended remediation** distinguishes an observed package, a historical fix boundary, a supported target and an untested source edit. Expand **Implementation and rollback** before scheduling work. A preview grants no authority to edit, build, publish, deploy or close a finding.

The public [Requests advisory](https://github.com/advisories/GHSA-9hjg-9r4m-mvj7) lists 2.32.3 as affected by CVE-2024-47081. The boundary 2.32.4 describes that advisory. It cannot establish today's supported build. For this example Krino recommends limiting sensitive inputs, checking for unintended disclosure with disposable data, rebuilding from the owning Python requirement and regenerated locks, running `pip check` and testing the application operation. With incomplete coverage the change stays on hold.

## Preparing inputs

Follow [the signed workload procedure](contextual-review.md#provision-a-disconnected-review). An organization reviewer verifies identity, distribution, stream, source, support, superseding advisories and compatibility. Only for an affected finding backed by a vendor advisory, the reviewer can add these fields inside the signed finding review. This is an illustrative fragment with placeholders.

```json
{
  "reviewed_vendor_version": "1.2.4",
  "support": {
    "method": "update",
    "supported_until": "2026-12-20T00:00:00Z",
    "preview_input": {"name": "requirements.txt", "sha256": "<lowercase digest of exact bytes>"}
  }
}
```

Use `backport` for a distribution repair with a source package and version on deb, rpm or apk. An already fixed build uses the existing signed `fixed` / `vendor_backport` disposition instead. A newer upstream release is unnecessary on that evidence. Older signed targets without support data remain review references. Freshness, coverage, conflicts and applicability still govern the decision. Reopen to refresh.

For edits, bind an exact direct dependency and optional `preview_input`. Include the corresponding bytes as standard base64 in the outer workload bundle's `preview_sources` object, keyed by the same SHA-256 hex digest. Hash before encoding. Keep these files private and free of secrets. Up to 16 distinct UTF-8 files of up to 128 KiB each are allowed within the unchanged 6 MiB bundle limit. Missing, extraneous and substituted files invalidate the bundle. The processor never opens the name as a path. Omit the reference and bytes for manual instructions.

Supported previews are deliberately narrow. See [positive and negative samples](../pkg/plan/preview_test.go).

* Flat Python exact pins in requirements.txt or requirements.lock, exact npm dependencies in package.json, a simple single require in go.mod, a minimal one-dependency pom.xml or a single implementation declaration in build.gradle.
* A digest-pinned two-line Containerfile or Dockerfile with an exact APT, DNF or APK pin.
* For an unconfined filter, add a top-level `seccomp_input` to the signed workload review with name and digest as above. Use a v1 pod.json with matching namespace, container and image digest or values.json with securityContext.seccompProfile.type. Only a unique explicit Unconfined value can become RuntimeDefault. Render the chart and verify the admitted pod and runtime separately.

Each preview is a separate proposal against the original bytes. Check the original hash, compare the range at `byte_offset` to `before`, replace only that range with `after` in a private copy and verify `candidate_sha256`. For changes to one signed file in one workload, expand **File repair** to see the combined candidate and linked campaigns. The export contains `workload_context.file_repairs`. Check every input pin and individual edit, deduplicate identical edits and apply the combined ranges **from highest offset to lowest** against a private copy. Compare its hash with the combined candidate hash. A missing, overlapping, held or ambiguous linked edit withholds the combined preview. The limit is 256 proposals per file and 128 KiB after editing. Re-review the entire result. Campaign approvals, maintenance holds and independent test requirements still apply. Generated locks, transitive dependencies, complex manifests, YAML and ambiguous changes need owner review. Source outside the edit is omitted. No dependency solver runs during review.

## Plan and verify

Campaigns group compatible actions within dependency waves and retain unique advisory and workload lists, shared windows when available, owners, holds and prerequisites. Count the union of advisories across alternative actions. A restricted view cannot establish the complete order. Configuration corrections remain separate from package targets.

Preserve the original digest, configuration and recovery point. Obtain change authorization, build an isolated candidate and compare inventories, privileges and configuration. Require independent current before-and-after evidence including new and residual risks, representative transactions, resource checks and verified restoration. Quarantine failed candidates. A preview, mitigation or absent scanner observation cannot pass these gates.

## Repeat the checks

Run `go test ./pkg/plan ./pkg/report` for deterministic fixtures. Stage CVE-2024-47081 with `--github CVE-2024-47081` under the approved public research procedure. Set KRINO_UNTEMPLATED_TEST to that pending file and run `go test -count=1 -v ./pkg/report -run '^TestPublicUntemplatedRepair$'`. The test signs locally with an ephemeral fixture key and uses a controlled observation. It does not activate a feed or measure scanner accuracy.

## One application, multiple Python inputs

In the linked registry image, open the application, then **Application remediation plan**. This view requires a signed workload review. It stays within the exact registry association, platform and application. It groups related direct Python changes in the same campaign wave with matching prerequisites and window. Open each action to see change risk, ownership, holds, timing and the affected findings. Open a finding for consequences, implementation, interim protection, compatibility and recovery. The counts deduplicate advisories and withhold potential credit when a reported occurrence lacks a reviewed target. A reviewed target still needs approval, compatibility checks and independent assessment. Historical items remain visible.

Use the existing signed preview inputs for requirements.in and requirements.txt. Each file must have a distinct reviewed digest. Use exact numeric three-part releases. The planner checks the source bytes and edit locations, normalizes equivalent Python package spellings and rejects incompatible pins across files. It emits workload_context.python_plan with file hashes, exact edits and direct version pairs. This is a private proposal. No user-provided path becomes a host filename. Preserve old locks and require a fresh solver run. Includes, URLs, platform markers, ranges, generated locks, conflicting reviews and missing authorization cannot be treated as coordinated edits. The view covers submitted inputs only. It cannot infer the rest of a repository.

The [bounded public trial](image-qualification.md#coordinated-python-trial) consumes the same plan representation under a separate test permit. There is no console-to-builder permission transfer. General private application dispatch, customer lockfile ecosystems, Java and Node resolution and multi-namespace scheduling remain open.

## Compare a proposed repair with a signed trial

The registry finding now includes **Replacement review** when an exact upstream comparison is possible. Krino looks up the reviewed replacement, or the first historical fix boundary when no current target exists, across the locally verified research revision. Another advisory can block a proposed version even when the scanner reported only the original finding. Matching uses ecosystem, package name and exact numeric version. Python project spellings are normalized. A conflicting range is sufficient to hold a change. An empty result grants no approval. The comparison only covers explicit versions in supported package records. Distribution builds require their own vendor evidence. No package names or inventory are sent to a publisher.

A complete signed workload proposal can display **Repair SHA-256** under **Review coordinated Python inputs**. Use the current authorized review, verify the application, reviewer, source, schedule and expiration and preserve the digest through a separate authenticated channel. Compare it during [image review](image-qualification.md#compare-the-expected-repair). The original manifest, tenant, platform, component-to-advisory pairs and replayable proposal must agree. Missing edits, ambiguous targets and conflicting reviews cannot produce a matching two-dependency trial. The digest covers a software change and can be identical for two workloads. Check workload identity and application tests independently for each workload.

The private resolver accepts reviewed canonical names, two- or three-part numeric versions and digest-pinned pure Python wheels. The closed runner still permits only its signed public jobs. During resolution pip receives only normalized direct requirements. It selects transitives offline. Krino checks the resulting names, exact versions, roles, hashes, origin and withdrawal flags against the approved graph, refuses extra wheels and regenerates a sorted hash lock. Bounds include 64 installed packages, 128 approved wheels, 16 MiB per wheel, 64 MiB total, 8 KiB lock and the existing isolated process limits. No arbitrary project files, URLs, scripts, source distributions or unreviewed substitutions. A private test used Requests as the only direct dependency and certifi as a transitive dependency. The two locks reproduced the controlled two-direct-input locks. General customer job admission and non-Python solvers remain open.
