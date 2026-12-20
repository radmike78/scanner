# Architecture

The [container lab](image-qualification.md) isolates signed plan issuance, a local rootless build worker, evidence recording and offline review. It shares the coverage-v2 importer, qualification classifier and pinned Cosign verifier with existing workflows. Candidate decisions never authorize deployment.

See the [proposed assessment and governed remediation architecture](governed-remediation.md), [package audit](assessment-gap-analysis.md) and [integration roadmap](release-readiness.md#integration-roadmap). The release matrix distinguishes available behavior from design targets.

## Kubernetes product boundary

The [current release matrix](release-readiness.md#kubernetes-product-sequence) governs scope and acceptance. The following design builds on the Go control plane. It describes target behavior wherever a component is still partial. The older collection and runtime sections below include deferred designs.

- Package the platform with [Helm and standard Kubernetes resources](../deploy/platform/README.md). Use OCI artifacts, PostgreSQL and the existing tenant roles, queue, audit and recovery paths. Keep the standalone [Podman evaluation](evaluation.md) and disconnected CLI usable without Kubernetes, a cloud subscription, a GPU or an AI provider.
- Target upstream Kubernetes, OpenShift, Tanzu, Nutanix Kubernetes Platform, Rancher, EKS, AKS and GKE. Test RBAC, network policies, restricted security contexts, arbitrary non-root UIDs, storage, restore, rotation and rollback separately on each claimed platform. KubeVirt remains a future extension. Preserve Linux guest trials, host and Windows evidence paths and their regression tests.
- Keep tenants, registry readers, builders, independent assessors, signers and human approvers separate. The control plane gets no host runtime socket. No approval, recommendation, signature or CLI option in this milestone can publish or deploy an image.

### Registry to workload

The [approved image queue](approved-images.md) runs in the existing local processor. The browser selects current catalog descriptors and an exact approved worker selection. Only the latter crosses the private socket. The database fences execution with an expiring claim, commits the normalized snapshot through the original job path and associates partial results on successful replay. Imported profiles still require separate analyst association. No registry credentials enter the scan queue or the offline worker.

For a registry origin the queue validates every link against the exact worker image during admission and claim. PostgreSQL continues to fence the captured catalog and tenant. A second private socket connects only the audit worker and a bounded TLS relay. A separate expiring grant binds the audit policy hash and authorized platform manifest. The relay has no database or signing credentials. Only the processor can opt into [encrypted capture](approved-images.md#optional-encrypted-originals). No source bytes enter the browser. Existing signed image evidence remains a separate verification path.

The [implemented reader and import profiles](registry-profiles.md) use private administrator files, a tenant-bound manager and schema 10. Registry metadata goes to bounded RLS history. Profiled jobs carry a validated immutable header and original saved bytes. The worker schedules independent decoders through evidencebatch. Replay recomputes the snapshot under the same selected scope. Neither the browser nor the assessment worker receives connection credentials. The following table also describes future live assessment work.

| Boundary | Reuse | Next implementation contract |
|---|---|---|
| Connection | [Registry credentials and scope](../pkg/registry/scope.go), pull-secret and private CA support | Store tenant, connection ID, canonical HTTPS authority, authorized repository prefixes, CA reference and rotating credential reference. Resolve scoped read/pull tokens at the worker. Deny redirects across credential boundaries. Support robot and service accounts, Kubernetes Secret references and provider workload identity where available. Keep publishing identities separate. |
| Discovery | [OCI collector](../pkg/collect/image.go), [bounded offline inputs](../pkg/collect/offline.go) | List only explicitly authorized repositories and tags with bounded pagination, per-connection concurrency, rate limits and backoff. If enumeration is denied, offer manual authorized paths. Distinguish no permission, no results and incomplete enumeration. Recheck scope on every page and at dispatch. |
| Identity | [Kubernetes inventory](../pkg/kube), [operator](../pkg/operator), [fleet](../internal/platform/fleet.go) | Bind each alias and observation time to index digest, selected manifest digest and OS/architecture/variant. Link to cluster, namespace, workload UID, container and deployment revision. A moved tag creates history. Do not inherit runtime evidence across applications or platforms. |
| Work and cache | [Evidence batch](../internal/evidencebatch), [PostgreSQL jobs](../internal/platform/jobs.go) | Reuse verified blobs within the authorized tenant and trust scope. Key results by manifest, platform, scanner/version, configuration, inventory, feed digest and validity. Share an SBOM only when the engine supports equivalent coverage. Preserve independent inventories and originals. Reject substituted, stale or revoked inputs on every reuse. |
| Review | [Saved report import](unified-reporting.md#import-saved-scanner-results), [image review](image-qualification.md) | Separate imported, live, inventory-only and sample evidence. Preserve raw observations, lineage, disagreement and explicit coverage gaps. Require the independent coverage policy even when the assessment profile requests fewer engines. |

Target OCI Distribution first for Quay, Artifactory, Nexus, Harbor, Docker Hub, GHCR, GitLab, ECR, Azure Container Registry, Google Artifact Registry, OpenShift integrated, self-hosted and disconnected registries. Add adapters only for identity, discovery or event differences. These are interoperability targets. No blanket compatibility claim. Exclude credentials from logs, reports, layers and inference inputs.

The [audit transport](approved-images.md#larger-images-and-blob-storage) accepts exact platform grants. An optional parent pin narrows the grant and is enforced against the saved catalog link and registry bytes. The credentialed relay and network-isolated worker use separate bounded temporary files. Only the worker expands layers. It validates the entire spool before interpreting the inventory and keeps the original platform identity through downstream review. Discovery has no object storage redirect authority.

### Scanner policy and scheduling

A versioned tenant profile will select a nonempty subset of Krino, Trivy, Grype and Clair or explicitly resolve all available at scheduling time. Record requested, enabled, applicable and completed sets separately. Show disabled and unavailable engines before confirmation. Never silently shrink a requested set on failure. Snapshot the policy and scope with each job. Allow assignments to registry, cluster, namespace and application. Intersect administrator limits, reject ambiguous overrides and require explicit changes for future runs. Existing evidence remains bound to its original policy.

Use one slot for sequential work, bounded reservations for concurrent work and Batch.RunAdaptive for adaptive work. Bound per-engine and whole-job timeouts, millicores, memory and scratch MiB, per-job scanner slots and simultaneous workload jobs independently. Enforce limits in isolated workers as well as admission. Include Clair and PostgreSQL in resource measurements. Schedule assessment and feed updates separately. Avoid idle engines. Test backpressure, cancellation, lease expiry, interruption, stale cache, duplicate dispatch and recovery. Resource denial is a visible gap.

### Graphical workflow

The [evaluation workspace](../cmd/krino-eval/image-review.js) links registry → repository → platform manifest → saved assessment → component → vulnerability → consequences → remediation. The [analyst history handler](../cmd/krino-local/images.go) reuses tenant-scoped evidence replay, the workspace concurrency gate and bounded history. It returns no more than 4,096 rows and 4 MiB within a 12-second context. A replay failure invalidates the summary. Registry exports stay in the browser and grant no access. No new database or credential path is required.

An exact container manifest identifies possible claims. Only an explicit analyst decision on a current server capture contributes to registry summaries. [Schema 8](platform-storage.md#registry-review-migration) reuses saved jobs and stores the single selected descriptor after successful decoding. The tenant manager is trusted to record registry metadata. No job, queue retry, tag or uploaded catalog can grant that connection. This is an operator assertion with an audit record. Publisher and workload identity require additional independent evidence. An explicit platform conflict prevents a match. The browser checks the stored snapshot digest, scope and finding count on opening a report, then checks the campaign job, index and finding identity before offering review. Existing decision routes enforce authorization. Saved claims may lack platform, dependency or vendor evidence. Live discovery, independent validation and workload correlation remain separate requirements.

Target coverage across the evaluation and future workload views follows below.

1. Show connection health, authorized repository count, last assessment, outstanding coverage and priority. Select one, many or all authorized repositories and review tag or digest scope before starting.
2. Show image counts, unique CVEs and affected instances separately. Show missing assessment as unknown and partial counts as observed only. Expose digest history, platform, KEV count, scanner status, freshness and prioritized actions.
3. Show component identity, installed version, direct and transitive dependencies, vendor fixes and each scanner's source evidence. Explain aliases, disagreements, VEX authority and suppression review date.
4. Expand each consequence with affected application, supporting facts, prerequisites, privilege boundaries, uncertainty and mitigation. Link to a shared remediation campaign, candidate tests and independent decision. Retain the baseline and require human approval before any future publication.

## 1. Vulnerability scanning (static)

Inventory → SBOM → match.

- **Containers:** pull over the OCI distribution spec, walk layers, read package
  databases (apk, dpkg, rpm) and language manifests (`package-lock.json`,
  `go.sum`, `requirements.txt`).
- **Linux VMs:** mount the disk read-only via libguestfs and read the same
  package databases.
- **Windows:** a separate extractor family — registry hives, CBS servicing
  state, WinSxS component versions, MSI/uninstall keys. See
  [windows.md](windows.md).
- **SBOM as the intermediate format** (CycloneDX or SPDX) so inventory is
  decoupled from matching.

## 2. Configuration auditing (static)

Policy as code, so rules are data rather than compiled logic: CIS Docker and
Kubernetes benchmarks, Dockerfile smells, K8s manifest checks (privileged,
hostPID, missing limits), and OpenSCAP/SSG content against CIS OS benchmarks for
VMs. Secret scanning — entropy plus regex over layer filesystems — belongs here
too.

## 3. Runtime risk (dynamic)

An agent on the host. eBPF on Linux, ETW on Windows nodes, and an in-guest agent
if guest-level VM visibility is ever in scope. The agent emits observations; all
detection lives in the control plane. See [agent.md](agent.md).

## What gets wrapped, and what gets built

The parts worth rebuilding are engineering problems. The parts not worth
rebuilding are data-curation problems, and those take years to get right:
Alpine backporting patches without bumping versions, RHEL CPEs that do not line
up with NVD's, Java fat-jars that hide their coordinates, tens of thousands of
lines of curated SCAP XML.

**Wrapped as libraries, not shelled out to:**

| Concern | Dependency |
| --- | --- |
| SBOM extraction | `syft` |
| Vulnerability matching | `grype`, with `grype-db`/`trivy-db` as the feed |
| OS benchmark content | OpenSCAP + SSG |
| eBPF loader and verifier plumbing | `cilium/ebpf` (own probes, not own loader) |
| Go reachability | `govulncheck`'s symbol-level analysis |

**Built here, because nobody ships it:**

1. **Static↔runtime correlation** ([../pkg/correlate](../pkg/correlate))
2. **The unified asset model** ([../pkg/asset](../pkg/asset))
3. **Prioritization that isn't CVSS** ([../pkg/prioritize](../pkg/prioritize))
4. **Multi-engine consensus** ([../pkg/consensus](../pkg/consensus))
5. **A grounded assistant** ([../pkg/assistant](../pkg/assistant))

## Data flow

```
   registry / local store / proc root / libguestfs / registry hive
                              |
                              v
                        inventory (SBOM)
                              |
     +------------------------+------------------------+
     |                                                 |
  matching engines (grype, trivy, govulncheck)     policy engine
     |                                                 |
     +--------------------+----------------------------+
                          v
                    consensus merge          agents (eBPF / ETW)
                          |                        |
                          |                   event batches
                          v                        v
                       +--------- correlation ---------+
                                     |
                              prioritization
                                     |
                +--------------------+-------------------+
                v                    v                   v
             SARIF / JSON      terminal report     assistant pack
```

Everything downstream of inventory is a pure function of its inputs, which is
why the pipeline can be tested end to end from a JSON bundle with no cluster
([../pkg/bundle](../pkg/bundle)).

## Boundaries that matter

**The agent never decides anything.** It ships observations. A bad detection
update cannot wedge a privileged DaemonSet, and detection rules can be rolled
out and rolled back centrally.

**Correlation never treats silence as absence.** An asset no agent watches is
`unobserved`, never "unused"; a window in which the agent dropped events proves
nothing. Both rules are enforced in code and tested, because the failure mode —
quietly demoting real findings — is invisible when it happens.

**Suppression always cites a document.** Only vendor VEX statements suppress.
Everything else is demoted to a visible bucket with a reason attached.

## Language and formats

Go: static binary, mature OCI libraries, first-class eBPF support. SARIF for CI
consumers, CycloneDX/SPDX for SBOM, OpenVEX/CSAF for exceptions, and a local
cached vulnerability database so scans work offline and fast.

## Guest remediation assurance

The Go lab dispatcher validates the original inventory, campaign and
single-use authorization before handing a local selector to Ansible Runner.
The unprivileged offline guest worker boots disposable overlays. Its result
is an observation. A separate recorder binds that receipt to its execution
key. An independent test authority owns the expected results, scanner policy
and vendor decision. A distinct scanner producer signs each host snapshot.
An assessor signs the linked phase evidence offline after inspecting it.

The [qualification verifier](guest-qualification.md) checks this chain on
every read. It compares OS inventories against Syft, checks boot continuity,
configuration, controls, tests and scanner disagreements, and emits a
review report. Fleet rendering joins that report to exactly one current
tenant campaign. The PostgreSQL tenant role has no signing capability.
Neither dashboard mutates lifecycle decisions. Key custody, acquisition and
validation must be separated operationally.

### Evaluation review boundaries

The authenticated console sends review inputs to the existing private processor.
Project review binds edits to the supplied input hashes. Manifest review compares
configuration and inverse changes without cluster credentials. Header review accepts
supplied observations. None of these paths grants execution or deployment rights.
Native resolvers operate separately against authorized local inputs. The registry
reader and pull worker each require their own explicit token service policy.
Managed directory assertions can only narrow an existing identity grant.
See the [evaluation changes](evaluation-notes.md) for interfaces and operator guides.

## Evaluation worker and decision boundaries

[Controlled execution](application-trials.md) uses a separate local socket and
an allowlist of fixed exercises. Uploaded projects are reviewed as data. They
cannot supply worker commands. The [campaign desk](fleet-export.md) uses the
existing tenant ledger with per-event optimistic concurrency. The
[staging receipt viewer](kube-rollout.md) verifies evidence independently of
the staging API client. Neither review endpoint can publish or deploy.
