# Review a Node.js project

Open the project review as an analyst. Supply the original package.json, package-lock.json v3 and every declared workspace manifest. Use logical names such as `packages/api/package.json`. Select Node.js and enter each reviewed package with its installed and intended numeric version. Use only authorized, sanitized inputs. Save the review JSON. A transitive change may affect only the lock. A package repeated in several manifests must have a consistent original version and change everywhere.

For one-level patterns, submit every matching manifest. The planner derives the set from those inputs and compares each directory and link to the lock. The isolated npm process sees only reviewed manifests. Missing members, mixed wildcards, recursive patterns and extra unbound manifests stop the build.

The planner checks up to 16 files, 128 KiB each, subject to the shared request budget. It checks workspace links, exact direct declarations, reachable transitives, consistent identity, canonical npm registry tarball locations and SHA-512 integrity field syntax. A simple pin conflict blocks the proposal. Native npm determines range compatibility in the isolated step below. The browser does not install software or send packages to a registry.

Supported here are explicit `packages/<name>` or `apps/<name>` workspace directories or one literal workspace pattern (`packages/*` or `apps/*`), hoisted graphs with one copy per dependency and no workspace-to-workspace links, exact direct versions, and exact, caret or tilde three-part transitive ranges. The preview is conservative around whitespace, escapes and repeated key names. Nested installs, peer, optional and development graphs, platform-specific materials, private registry URLs, overrides, and arbitrary scripts as a build mechanism remain outside the npm workflow. A held review needs corrected inputs and a fresh decision. A clean comparison only covers records available locally.

## pnpm and Yarn Classic

In **Project review** choose Node.js and select a single package.json and either pnpm-lock.yaml or yarn.lock. Folder discovery recognizes one root lock. Keep npm workspaces on the npm path. Supported alternate locks describe one unscoped numeric version per package, exact direct declarations, no development, optional, peer or workspace dependencies and a hoist-compatible graph. Transitive packages may use exact, caret or tilde ranges in the approved archives. A transitive-only change may leave package.json unchanged.

* Use pnpm 11.25.0 with a version 9 lock, default importer and settings, and simple dependency snapshots. Only literal metadata for reviewed archives enters the private v11 cache. The cache cannot establish publication age. Check package age, integrity, lifecycle and support before approving the material.
* Use Yarn Classic 1.22.22 with its generated v1 lock, registry.yarnpkg.com tarball URLs and one selector per package. The historical SHA-1 fragment is used for Classic cache naming and URL compatibility. Require authenticated archive hashes, operator job pinning and SHA-512 integrity for every package. Yarn Berry, Plug’n’Play and custom registries are unsupported.
* A packageManager declaration must agree with the installed manager and pinned release. Place a trusted absolute path to the approved standalone JavaScript CLI on the worker PATH, with pnpm resolving to pnpm.mjs or pnpm.cjs, or yarn resolving to yarn.js. Use symbolic links in an operator-managed image. Keep npm 11 and its bundled cacache installed too. Project wrappers, Corepack downloads, repository hooks and submitted configuration are excluded.

Prepare both tarball sets under **Prepare offline resolution**. The network-denied worker reproduces the supplied lock byte for byte with the native tool and regenerates its replacement. Any drift in tool, material, expected edits, dependencies or retained package content fails the job. The worker also generates a separate internal npm graph from the same materials. Candidate construction runs offline npm ci for a hoisted installation, checks installed files against the approved archives, and returns the native candidate lock. It never substitutes an npm lock in the application or claims to reproduce isolated pnpm symlinks. Apps requiring those links are unsupported.

Use **Remediation** to request authorization and download the signed record and candidate lock. Verify each target version, test application behavior and restore the original on the separately authorized test host. The package checks do not establish vulnerability closure. For focused development checks use `python3 -B scripts/test_dependency_build.py Build.test_pnpm Build.test_yarn` with the specified worker tools.

## Resolve after separate approval

Use a dedicated, offline, non-root worker with private bounded scratch, no network, no secrets and a trusted tool path. The operator verifies source permissions, the signed current intelligence revision, artifact provenance, compatible license and support status, plan identity, tenant, expiry and change authorization. Pin the **entire** input through that authenticated process. A digest supplied by an uploader cannot confer approval.

Prepare one private JSON object under the following contract.

| Field | Value |
|---|---|
| review | Unmodified project review JSON object with no holds, a current research digest and expiry |
| files | Map from every logical input name to standard base64 of the exact input bytes |
| original | Array of standard base64 npm package tarballs for the exact original external graph |
| candidate | Equivalent array for the approved replacement graph, including unchanged packages |

Supply one archive per name per graph. Keep the JSON within 32 MiB and each archive within 4 MiB compressed, 16 MiB expanded and 4,096 entries. Up to 256 external packages are accepted per graph. Use the independently received job pin and redirect only to a fresh private output file.

```sh
umask 077
set -C
python3 -IB scripts/node_resolve.py "$APPROVED_JOB_SHA256" <job.json >candidate.json
```

Check for exit status 0 before reading output. The helper requires Python 3.11+ and an operator-provided standalone Node.js with npm 11 and its bundled cacache. It reads package manifests without unpacking files to disk. It builds fresh offline metadata caches from approved package archives, runs npm with scripts, auditing, remote fetch and binary linking disabled, reproduces the original lock entries, then regenerates the candidate lock. It checks every package version, archive integrity, dependency delta, source digest and reviewed change. No user path, npm configuration, credential or code enters npm's working tree. The external worker must still enforce aggregate CPU, disk, memory and execution limits.

Output contains base64 candidate manifests and lock, file hashes, version changes, npm version and job digest. Keep it private. This step cannot authorize construction or deployment. Preserve the baseline, review lock changes and require separate isolated image construction, application and restart tests for all affected workspaces, SBOM comparison, independent reassessment and recovery. Quarantine failures. No independent security clearance, candidate image or signed release is generated by this helper.

## Developer checks

Run `go test ./pkg/plan -run Node` and `python3 -B scripts/test_node_resolve.py`. The latter exercises native npm with generated inert packages, a coordinated direct and transitive repair across two manifests, an incompatible range, stale evidence, holds, substituted input and prohibited source forms. It explicitly skips the native test without standalone npm 11. Tested with Node.js 24.22.3 and npm 11.19.1, including cacache 20.0.4. These operator-provided tools are outside the Krino distribution. Review upstream notices, licenses, advisories and cache compatibility before provision or redistribution.

## Run a closed application trial

This engineering exercise uses the same native lock resolver on a fixed public checkout, without accepting uploads or approving a customer project. Use an unprivileged Linux account, Python 3.11+, libseccomp.so.2, trusted Node 24 and standalone npm 11 with its bundled cacache. Run in private scratch with no credentials. No package registry, external project, Docker socket or network is needed.

```sh
umask 077
set -C
python3 -IB scripts/node_trial.py candidate >candidate-trial.json
python3 -IB scripts/node_trial.py regression >regression-trial.json
python3 -B scripts/test_node_trial.py
```

The worker applies file, CPU and descriptor budgets and denies socket creation, connection and io_uring creation before starting npm. It checks the reviewed application and package bytes, regenerates the lock, validates the complete graph and seeds a private content cache with the two pinned fixture packages. Native `npm ci` runs offline with lifecycle scripts and binary links disabled. The worker checks installed contents and the one allowed workspace symlink before exercising the local order calculator with restricted filesystem access. It repeats the candidate transactions in a fresh process and reinstalls the original into a new directory for recovery.

Each receipt records the actual prices, lock and application digests, versions and decision. The good candidate remains held. The intentional regression adds one cent to each price, which must fail application tests and move the build into quarantine. A successful command for the regression means the negative control behaved correctly. Worker failures return a nonzero exit status. Trial files are discarded when the process finishes normally. The application digest covers source, installed contents, the reviewed lock and the workspace link. It is not an OCI image digest. This controlled local exercise provides no security verdict, release permission, customer build execution or production rollback.
