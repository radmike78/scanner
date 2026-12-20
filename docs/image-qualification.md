# Container image qualification

## Evaluation scope

Use **Remediation → Remediate a container image** to group findings on one manifest, compare proposed changes and review alternative strategies. Confirm affected versions, advisory, source, support, runtime and risk with each owner. Prefer a supported repair that preserves the release. A mitigation or time-limited exception leaves the underlying risk open. Only the three closed lab recipes below run. The web application has no build socket or signing service.

| Linux amd64 example | Approved change | Compatibility checks |
|---|---|---|
| Debian 13 slim | passwd 1:4.17.4-2 to 1:4.17.5-0+deb13u1 via dpkg | Verify Debian security InRelease, index and exact package, check APT consistency and reject collateral changes |
| Ubuntu 24.04 | Replace the pinned parent | Match all 16 changes in ubuntu-delta.json, reject other package and runtime-setting changes |
| Python 3.12 on Alpine 3.24 | certifi 2024.6.2 to 2026.11.20 | Verify wheel hash, install offline without dependency downloads, run pip check |
| Same Alpine baseline | Same wheel with broken preprocessing configuration | Reject on incorrect output even when HTTP readiness passes. Replay the original |

The application is a small release 1.0 CPU classifier. It checks one fixed linear prediction, HTTP readiness, authorization denials, 20 transactions and temporary data integrity. Two separate runs check repeat startup. A final run reuses the verified original image. This does not test a model framework, GPUs, persistent data, databases, production traffic, or orchestration rollback. No claim of a CVE fix follows from these examples.

## Installation and execution

Keep the [normal quickstart](evaluation.md) unchanged. Use a separate disposable Linux amd64 account per tenant, with a private home, private working directory, local rootless Podman, subuid/subgid mappings, cgroup v2 CPU and memory delegation and an externally enforced storage quota. The hosted profile uses Ubuntu 24.04. Provide Go matching go.mod, Python 3.12, OpenSSL, GnuPG, curl, tar, coreutils and Bash. Reserve space for four pinned public base images, tools, scratch layers and evidence. A runner with two CPUs, 4 GiB RAM and 8 GiB of private scratch is a starting budget, not a measured minimum. Do not run under sudo, forward a host socket, share credentials, or use an existing production Podman account.

To reproduce the public comparison on a clean disposable worker, run from the repository root.

```sh
set -eu
umask 077
export RUNNER_TEMP="$(mktemp -d)"
python3.12 -m venv "$RUNNER_TEMP/runner"
"$RUNNER_TEMP/runner/bin/python" -m pip install --only-binary=:all: --require-hashes -r deploy/automation/lab/requirements.txt
KRINO_LAB_RUNNER="$RUNNER_TEMP/runner" bash deploy/automation/image/smoke.sh
bash deploy/automation/image/record.sh
go build -o "$RUNNER_TEMP/krino" ./cmd/krino
LAB="$RUNNER_TEMP/image-lab"
python3 -IB deploy/automation/image/replay.py "$LAB/public" "$RUNNER_TEMP/krino"
```

The smoke helper is test-only. It fetches approved public material, compiles the reviewed application, generates a one-use Ed25519 plan and removes the temporary private key before execution. Ansible Runner dispatches only the fixed localhost playbook. Without KRINO_LAB_RUNNER, the helper directly exercises the same Python worker. No imported shell commands, build files, inventories or remote targets are accepted. The recorder runs after execution and creates a separate, ephemeral P-256 key. One hosted runner does not demonstrate independent administration. Never supply private data to this example or upload a customer packet to a public runner.

## Operator contract and disconnected transfer

The entry point for already provisioned, dedicated workers is

```sh
umask 077
timeout --kill-after=15 1200 python3 -B deploy/automation/image/worker.py \
  "$STATE/$TENANT" "$SOURCE" "$PLAN_AUTHORITY_SHA256" "$TENANT" "$SYFT"
```

1. Independently approve the exact checkout and compiled application. Pin the linux/amd64 **child** manifest references in provider.py, never a tag alone. Preload all referenced identities into the dedicated Podman store. An approved transport may use a private mirror or imported archives only if the expected RepoDigests survive transfer. Verify transport signatures against the organization's registry policy. Never pass secrets as arguments or bake them into layers. Arbitrary customer sources, Docker conversion, registry discovery and multi-platform rebuilds are outside this provider.
2. Stage the probe, two wheels, candidate.deb, InRelease, Packages.xz, debian.asc and bookworm.asc using the names and origins in smoke.sh. Transfer Syft 1.57.2, Cosign 3.1.6, verified runner wheels and trusted public keys on approved media. Check the pinned tool hashes. Reject expired or changed security metadata. Keep the authenticated original repository snapshot and exact approval separately. Wheel hashes establish exact bytes only. Verify upstream support and redistribution terms separately.
3. Use demo.py fixtures as a **format example**. Have an independent authority review the canonical sorted compact JSON plan, approve the SHA-256 of the provider, probe and inputs, tenant, owner, random 32-byte nonce, exact delta, profile limits and UTC epoch window of at most one hour. Place plan.json, its raw Ed25519 plan.sig and public authority.pem in the private source directory. Supply the full PEM SHA-256 independently. Use owner-only files, trusted read-only input staging and a persistent 0700 tenant state directory. Provision no signing credential in the worker.
4. Disconnect network access at the worker boundary. The build and application containers explicitly use no network. Pulling, tool downloads and archive refresh occur separately. The signed batch runs at most two trials concurrently, with one tenant writer, exclusive nonce reservations and reuse of a matching original within that batch. The provider invokes Podman locally, exports OCI layouts, checks descriptors, hashes runtime attributes and creates three Syft outputs. Restrict the worker itself with a parent cgroup, disk quota and time budget. A stuck or cancelled task requires account cleanup and review. The next exclusive invocation quarantines interrupted jobs before scheduling. Do not remove reservations or blindly retry.
5. Retain the private tenant folder, including original/image and candidate/image, build logs, SBOMs and state. Keep the original immutable and separately backed up. Check manifest hashes and every referenced blob after transfer. A failed candidate stays quarantined. Do not publish or apply a candidate to any running workload. Remove only disposable worker resources after verified export. Do not prune shared stores.

The reference workflow uses Podman-native OCI layouts. Harbor, Quay, Artifactory, Nexus and Pulp require operator verification of digest preservation, trust, access controls, retention, offline transfer and referrer support. No product-specific interoperability has been established.

## Review CLI and signing

For public **test packets only**, compare the pins against the original workflow log. For private evidence use a separate trusted channel. Extract on Linux under umask 077 into owner-only directories. Example for the test packet produced above

```sh
E="$LAB/public"
"$RUNNER_TEMP/krino" image-review --tenant evaluation --evidence "$E/debian" \
  --authority-sha256 "$(cat "$E/authority.pin")" --recorder-sha256 "$(cat "$E/recorder.pin")" \
  --format dashboard >debian.html
```

A verified held packet writes a report and exits nonzero. Invalid packets fail before rendering. Default output is JSON. Expired build permits are historical only. Use a fresh controlled trial for qualification. The authenticated plan, chain of state records, recipe, logs, config hashes, manifests, inventory hashes, original signature and two CycloneDX attestations must agree. Detached Cosign sign-blob and attest-blob bundles use pinned P-256 SPKI SHA-256 and Sigstore v0.3, with no online lookup. This profile does not establish a public transparency timestamp or sign registry tags.

### Independently check the OCI image bytes

The offline reviewer recomputes the allowed package and license changes from the two native Syft inventories. It checks the embedded platform manifests and configurations, distribution stream, execution settings and probe digest against the plan. A report-only replay leaves `image_layers_verified` false. Never infer the presence of the images from their manifests.

To test the complete layer path, preserve both original/image and candidate/image from the job. Transfer each OCI layout to a private, single-tenant assessor account on trusted media. Make separate copies of reused layers. The assessor requires private regular files with one link, owned by that account. Do not use symlinks or a writable shared worker directory. For the disposable lab only, stage copies from the trusted, stopped runner as follows. Use the actual job directory and a fresh output path.

```sh
umask 077
IMAGES="$(mktemp -d)"
for stage in original candidate; do
  mkdir "$IMAGES/$stage"
  cp -R --no-preserve=mode,ownership "$JOB/$stage/image/." "$IMAGES/$stage/"
done
"$RUNNER_TEMP/krino" image-review --tenant evaluation --evidence "$E/debian" \
  --authority-sha256 "$(cat "$E/authority.pin")" --recorder-sha256 "$(cat "$E/recorder.pin")" \
  --images "$IMAGES" --format dashboard > checked.html
```

Check both OCI 1.0.0 layouts against the single selected manifest per directory. Only the supported gzip profile is accepted. Each side allows at most 64 layers, 512 MiB total compressed and 512 MiB total expanded. The reader verifies the stored digest and the expanded diff ID while streaming. It also checks the last layer's executable, owner, mode and authorized preprocessing profile. It neither extracts files nor starts a workload. A bad layout stops rendering. Verified layers alone still return a held report. Include --images on independently assessed, signed or approved review requests. No command here grants production authority.

For integration testing, pass "$LAB/evaluation" as the last argument of replay.py after the executable. This uses private copies, exercises both real OCI layouts per workload and performs seven destructive-input tests only against temporary copies. Only public sample records leave the disposable CI worker. Preserve the original layouts separately in the authorized lab. The downloadable sample receipts omit image blobs.

### Independent evidence and human decisions

- Keep assessor, scanner, recorder, build authority, release and approval credentials outside one another's execution environments. Only trusted operators supply expected pins. Private keys are never supplied to image-review.
- With --assessor-sha256 require assessment.json, assessment.pub and assessment.bundle. The assessor signs the record digest, application, issue and expiry, vendor decision, independent application checks, control hashes and three coverage exchanges. Exact JSON field names are in internal/automation/image_assessment_linux.go. Require fresh results within 24 hours and the plan window. For each of before, candidate and recovery provide NAME.snapshot, NAME.sig, NAME.coverage, NAME.controls, a pinned-policy scan.pem and object-HEX for each original report or inventory. Coverage v2 must authenticate all four engines, matching feed, platform, configuration and original/candidate/original manifests. Approved independent scanner policies must come from a trusted source. Never infer a fix from silence.
- Independent probe results use original, candidate, restart and recovery with the approved thresholds. The control documents identify each manifest and the ten named checks in checkAssessment. Provide separate review of the actual underlying evidence. These are assessor attestations, not automatic secret detection or cluster evaluation. The seven guest classifications apply. A positive target requires explicit affected → fixed → original affected evidence and an applicable vendor-update or vendor-backport decision. Disputed, mitigated and missing evidence hold the trial.
- Only after an independently qualified verdict may the separate release officer use an approved offline Cosign process to sign the exact candidate.manifest.json bytes. Verify release.pub and candidate.bundle with --release-sha256. The final independent reviewer signs approval.json, binding tenant, record, assessment, manifest and signature hashes, issue and expiry. See imageApproval in image_decision_linux.go. Verify approval.pub and approval.bundle with --approval-sha256. A decision of retain-for-evaluation permits offline retention only. A reject decision blocks it. The CLI has no deployment capability. No complete independently approved sample has been obtained.
- Compare all affected applications separately, including service dependencies, runtime controls, SLAs and required recovery. Shared digests suggest reuse of one build only. No evidence is inherited across tenants or profiles.

## Reproduction tests and handoff

Run make lint, go test ./..., go test -race ./... and python3 -B -m unittest discover -s scripts. replay.py checks the four lab records, replay consistency and 17 negative inputs. For browser verification render debian.html, ubuntu.html, alpine.html and negative.html from their respective packets, check each held exit and run python3 -IB scripts/test_image_browser.py INPUT_DIR PRIVATE_SCREENSHOT_DIR with Chromium and the Playwright dependencies in scripts/evaluation-browser-requirements.txt. Check metrics.json for two-worker timing and resource accounting. Child CPU and largest single-child RSS exclude detached container processes. Disk covers retained trial files only. Base layer compression, package timestamps and inventory identifiers can change output hashes. Recheck each exact digest.

The [release matrix](release-readiness.md) tracks engineering and independent acceptance separately. Keep the current 8 GiB guest limit until a signed per-job policy is bounded by the worker quota including two overlays, scratch and recovery, with capacity reservation and cleanup tests. Do not resize an EL9 image or bypass its checks to fit.

## Reconciling signed package observations

An independent review with `--assessor-sha256` also checks the bytes of each original engine inventory against its signed digest and count. Supply the same strict JSON component arrays as the coverage producer, up to 4 MiB each. IDs must be unique inside that engine's inventory. Use the exact Syft artifact type, name and version from the approved recipe. For example, the Alpine trial uses type `python` and package `certifi`. The vendor decision names the package, without an ecosystem prefix. A finding's opaque component ID must resolve within every reporting engine to one identical installed coordinate. Different input aliases require explicit normalization by the trusted producer before signing.

* All authorized replacements must be present in each inventory with the expected version. Every item must have exactly one corresponding Syft package. Automatic ecosystem or version substitutions are forbidden.
* Engines may cover different subsets. Excluding only authorized replacements, each must keep the same set across baseline, candidate and recovery. Together the inventories must account for every Syft coordinate. Coverage omissions hold qualification, and inconsistent authenticated evidence rejects the exchange.
* Engine version, application, configuration, feed, database hash, issuance, expiry, lineage and platform must agree across phases. Each row of `inventory_comparisons` retains the report and inventory references. The dashboard displays package counts and supporting evidence separately from the vulnerability verdict.
* A package match cannot establish that a vulnerability has been fixed. The separate `assure-images` comparison always returns `closure_verified: false`, even if the package difference is permitted. Its success code only means the requested comparison did not block.

Run `go test -count=1 ./pkg/report ./internal/automation -run 'TestEnginePackages|TestIndependent|TestImage'` for the contract tests. Synthetic contracts and retained lab packets are insufficient for independently administered acceptance.

## Coordinated Python trial

Run the existing Container qualification workflow in an approved disposable Linux environment. It retains the original four controls and adds a fifth public example named coordinated. The same smoke, recording and replay commands apply. The review packet includes python-plan.json and original and candidate copies of requirements.in, requirements.txt and requirements.lock.

The test issuer uses the Go planner for two historical inputs. Requests moves from 2.32.3 to 2.32.4 and certifi from 2024.6.2 to 2026.11.20. These are lab pins, not current support recommendations. Before signing, inspect both source digests, exact proposed changes, pinned public wheels, application, base digest, tenant and limits. The existing worker authenticates the permit and reserves its nonce. It reconstructs only the approved edits in private scratch. The fixed worker contract rejects arbitrary customer build inputs.

Pip in the pinned base resolves both inputs together offline. Require the exact local wheel hashes, native resolver report format, direct and transitive roles and expected package set. Regenerate both locks in scratch. Install with hash checking and no index, run pip check and compare Syft inventories, manifests, settings and license declarations. Exercise certificate loading and prepare a JSON HTTP transaction without sending it, in addition to the original classifier, restart and recovery tests. The application probe does not exercise a remote service. Check the signed lock hashes and each installed coordinate during offline replay. The two actions share no baseline cache with the single-package trials.

A single vendor decision is insufficient to qualify this two-advisory repair. The signed job names both advisory targets. Supply vendor and one additional_vendor_decisions entry in the assessor-signed assessment. Require an exact decision per target, current at review, all four explicit before, after and recovery dispositions per target, and python_client true for all four independent application probes. The earliest expiry controls. Missing or duplicate decisions reject the exchange. Any disagreement, unresolved target, introduced risk or failed recovery prevents qualification. The public example signs only evaluation evidence and cannot release a candidate. The source proposals, dependency trials and missing independently administered security evidence are different stages.

Repeat with go test ./pkg/plan ./pkg/report ./internal/automation and python3 -B -m unittest discover -s scripts. For offline browser testing include coordinated.html in the private review output. Expect five additional rejection checks for swapped or changed sources, proposal and locks.

## Compare the expected repair

Use the signed plan and recorder pins obtained independently of the trial directory. For a scoped coordinated Python proposal also supply the digest retained from the [authorized console review](repair-plans.md#compare-a-proposed-repair-with-a-signed-trial). Run with an absolute private evidence directory. Keep the existing independent assessment, image layer, release and approval options when reviewing a complete exchange.

```sh
krino image-review --evidence "$PACKET" --tenant "$TENANT" \
  --authority-sha256 "$AUTHORITY" --recorder-sha256 "$RECORDER" \
  --expected-repair-sha256 "$EXPECTED_REPAIR" --format dashboard
```

A different or absent trial digest, empty expected value, repeated flag or unrelated single-package packet fails without a dashboard. Omitting the option retains historical review. JSON records a successful supplied comparison as `expected_repair_matched`. A held trial can return a review and a nonzero status. Never interpret a matching digest or a rendered report as a successful security decision.

The verifier derives the digest from the signed job and exact proposal replay. Inspect both targeted advisories and the corresponding original and candidate versions under **Repairs under review**. Missing assessor evidence remains unverified. Independent controls, transaction checks, full before, after and restored evidence for each advisory, and checks for new or conflicting observations still apply. A signed trial record cannot authorize a new build, transfer approval to another workload or approve deployment. The closed workflow tests digest comparison and rejection controls. Its replay self-check is separate from independently obtaining the console digest.

## Approve the coordinated Python candidate in Chromium

Run the exact sequence in [Container qualification](../.github/workflows/image-qualification.yml) on a disposable rootless Linux runner. Install its hash-locked browser environment separately and set BROWSER_PYTHON during smoke.sh to exercise the live barrier. Record and replay the receipts, pin the recorder on the console side and run browser.sh receipt. Only the public evaluation recipe uses ephemeral test identities. The two browser phases bracket external recording. The approval is observed by a running Ansible-dispatched worker before it constructs the coordinated candidate. The other preauthorized recipes exercise the existing lab path.

The opt-in local path requires an administrator-provisioned single-tenant /build-lab and a running worker. The console cannot start arbitrary jobs. Keep the authority, worker, recorder, assessor and release keys separate. The signed image permit pins console (SHA-256 of decisions/console.pem). For tenant local sign exactly one coordinated job, also binding link (current registry association ID), original (manifest digest) and workload (signed workload digest). Use the existing orchestrate.py with the lab root, authority pin and final argument local. Pre-stage only the approved source bytes. The baseline must reproduce the signed original. Match the current database evidence, platform, targets and Python repair digest at request and approval. Discovery alone cannot authorize a build. No current matching assessment, stale evidence, disputed coverage or source mismatch leaves the job blocked.

* Isolate private directories with user mappings. Give the backend read-only control (authority.pin, recorder.pin, separate console.key in Ed25519 PKCS8 PEM), source, progress and recorded receipts, and exclusive decision write access. Give the worker only its scratch and progress writes plus read-only source and decisions. Never mount control, registry credentials, host sockets or an authority signing key into the worker. Retain signed records in independently protected storage. Exclusive creation prevents in-app overwrites but cannot protect against a malicious storage administrator.
* From the eligible application or Campaigns, review both source files, exact versions, compatibility and rollback. Request as analyst. Review as a different approver. A signed request alone cannot release the build. Approval binds the exact permit, job and original. The worker waits up to five minutes, verifies both decisions, checks the inputs again and observes cancellation between and during bounded operations. Stop or reject if evidence changes. Preserve the consumed nonce and use fresh authorization and separate job storage after interruption.
* Inspect application, inventory, recovery and each required phase and engine. Missing independent evidence stays on hold. Reject a failed candidate. Referral to a separate release review requires a signed, independently qualified and approved receipt. No publish or deploy operation is exposed.

The hosted browser uses the evaluation tenant and a disposable local router fixture. It does not exercise the local tenant's live PostgreSQL association or prove separate operator custody. The separate registry exercise cannot qualify the build. There is no automatic link between these two demonstrations.

## Python runtime evidence

New evaluation permits request runtime_inventory. The closed network-disabled client measures five installed distributions, the certificate bundle, the Requests utility module and the two withdrawn root fingerprints already used by the disposable TLS client lab. Signed test rows retain these observations for original, candidate, restart and recovery. Receipt replay checks exact file hashes against the reviewed wheels and versions against the lock and Syft inventory. Independent test submissions must agree with these measurements when the trial includes them. Historical evidence without these fields does not acquire new evidence on replay.

The UI separates the two public advisory prerequisites from deployment-specific facts. A withdrawn root in the bundle establishes its presence, without demonstrating interception. Requests credential risk depends on how credentials and URLs are handled. The application prepares an offline request without credentials. The test does not demonstrate disclosure, independent vulnerability closure or unrelated package safety.

## Signed recovery scope

New closed Python console permits use `"recovery_review":true` together with runtime inventory and the console key. The approver sees potential returning risks before authorizing the isolated restoration. The approval file contains a signed `approve-recovery` decision over the exact offer, including the job, original manifest and signed plan. A build-only approval fails for this scope. The verifier retains historical build-only receipts without interpreting them as explicit recovery decisions. A trial receipt gives no production rollback authority.

Review the signed observed bundle and module hashes separately from the predicted CVE impact. A returned trust anchor does not prove misuse. Configuration changes outside the closed recipe require their own before and after records. See [evaluation readiness](evaluation-readiness.md).
