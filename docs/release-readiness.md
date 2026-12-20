# Consolidated requirements, traceability and release readiness

[Evaluation track decisions](evaluation-readiness.md) · The four evaluation levels do not change any of the 17 external gates.

2026-12-20 · **Hold for commercial and government use.** This register retains delivery history, requirements and acceptance decisions. The [feature completion matrix](feature-completion.md) tracks engineering work by backend, API, console, tests and operational evidence. The [current roadmap](roadmap.md#evaluation-engineering) supersedes older sequencing and priority labels.

Develop the evaluation product across independent workstreams. Keep all prior controls and run applicable development and integration checks for each change. Independent scanner accuracy, the 200-case benchmark, verified remediation and production approval have their own [qualification backlog](feature-completion.md#separate-qualification-backlog). They constrain claims and deployment, without blocking unrelated implementation.

[Prior integration evidence](#private-evaluation-integration-from-0d19f2d3773784f73ecc7e06f1e1ac74eb2a67be)
and [external acceptance](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates)
govern the private evaluation. No production release is authorized.

### Customer project workflows · 2026-12-20 UTC

| Exercise | Development evidence | Boundary |
|---|---|---|
| [Isolated project resolver](project-resolve.md) | Authenticated PostgreSQL and Chromium runs with separate reviewer sessions. Native pip and npm regenerated locks. Maven compared two module inventories across three POMs. A browser-prepared Python job matched the approved input fingerprints through the signed result. | Local staging harness, engineering research and temporary keys. No general application build, deployment, independent scanner finding or vulnerability closure. |
| [Image-only construction](image-only.md) | Signed approval, package drift comparison, one-use ledger and replay rejection on controlled OCI archives | Compatible base replacement only. No production registry operations. |
| [Runtime inventory](kube-inventory.md) | Two cluster aliases, namespace filtering, owner resolution and optional operator record checks on controlled exports | No live cluster qualification. |
| [Offline recovery](evaluation-recovery.md) | PostgreSQL 17 disposable restore with matching tenant snapshots, audit and checkpoint. Both directions of cross-tenant access rejected. | No production backup access or site failover. |

All 17 external decisions remain open. The 200-case benchmark still has zero independent adjudications. See [development and integration status](feature-completion.md) for each supported subset.

### Python qualification and Grype sizing · 2026-12-20 UTC

**Hold. All 17 decisions remain open.** [The approval checklist](administrator-acceptance.md#next-site-decisions) distinguishes Krino limits from hosting and independent trust requirements.

- [Snapshot storage](grype-storage-review.md#explicit-storage-approval-for-the-same-snapshot-on-both-readers) supports a separately authorized quota and exact per-version admission across readers. Read-only hash measurements used the real retained regression database. No feed was activated. Reader and storage acceptance remain external.
- [Python runtime checks](image-qualification.md#python-runtime-evidence) compare installed distributions and application file hashes across four phases. Separate evidence for the exact registry workload, control review, original findings, explicit candidate disposition and restored security state remains required. A public lab receipt cannot close S0.
- [Twenty blind assignments](qualification-review.md) prepared. Zero independent adjudications against the 200-case target. No accuracy estimate.

### Registry evidence and repair verification · 2026-12-19 UTC

| Exercise | Evidence | Still required |
| --- | --- | --- |
| Console | Chromium, PostgreSQL, two authenticated test registries and two inert images with real certifi wheels. One approved historical advisory reported on 2024.6.2, no match on 2026.11.20. Both partial. Cancellation and reload exercised | A clean Podman evaluation and this local test have different infrastructure. No customer application qualification or current four-engine accuracy claim |
| Intelligence | [Replacement review](repair-plans.md#compare-a-proposed-repair-with-a-signed-trial) checks approved records for conflicts outside the reported finding. Freshness, ecosystem and historical boundary regressions | Comprehensive signed vendor coverage and independently adjudicated cases |
| Candidate | Two direct inputs and an alternative direct plus transitive graph resolved offline against pinned wheels. Same lock hashes. Conflicting requirements, missing transitive and altered hash rejected. [Trial identity](image-qualification.md#compare-the-expected-repair) replayed on retained signed public evidence | Private console dispatch, independent target decisions, functional and recovery assessment of the exact registry artifact, JavaScript, Java and Go solver trials |
| Feeds | Public regression Trivy metadata renewed through 2026-12-20 13:11 UTC. Both retained public archives passed signed transfer. [Grype capacity](grype-storage-review.md#repeat-the-bounded-review) still blocks live use | Independently administered volume, reader, producer, approval and quota tests |

Use the [single administrator intake](administrator-acceptance.md#coordinated-assessment-and-remediation-intake). S0, EL9, UBI, the independent benchmark, verified closure and all 17 external production gates remain open. No automatic publication or deployment.

### Coordinated application trial · 2026-12-19 UTC

| Area | Implemented or exercised | Open |
| --- | --- | --- |
| [Application review](repair-plans.md#one-application-multiple-python-inputs) | Authenticated PostgreSQL and Chromium regression with a signed synthetic workload. Two findings in one coordinated Python action, two file edits, matching lab proposal, separate registry isolated | General application repositories, private customer dispatch and wider fleet aggregation |
| [Offline Python](image-qualification.md#coordinated-python-trial) | Local rootless Docker compatibility check on the pinned Alpine Python base with network disabled. Two five-package pip locks, hash installation, pip check, certificate loading and HTTP request preparation passed. Signed Podman rebuild and replay covered by the separate container workflow | Current vendor support across ecosystems, general lockfiles, Java and Node solver trials |
| Independent decisions | Two separately scoped vendor decisions within one assessor signature, four-engine coverage and recovery checks. Negative controls for missing, substituted and conflicting evidence | No independent multi-engine results, no verified closure, no independently adjudicated benchmark additions |
| [Grype](grype-storage-review.md) | Resource and trust review found separate worker and coverage-producer limits | Storage, reader validation and authority blocked. No activation |

S0, EL9, UBI, independent recovery, comprehensive advisory synchronization, the 200-case benchmark and **all 17 external gates** remain open. No automatic publication or production deployment.

### Independent remediation review · 2026-12-19 UTC

| Area | Engineering evidence | Remaining work |
| --- | --- | --- |
| [Signed source review](repair-plans.md) | Combined exact edits on one authorized file, duplicate prevention, conflict holds, per-workload scope and linked campaigns | General lockfile resolution, cross-file compatibility, approved candidate builds for customer applications |
| [Image verification](image-qualification.md) | Package identity, count, digest, inventory drift, changed versions and disagreement checks. Four retained signed lab packets replayed on hold, 17 invalid copies rejected, 16 offline Chromium layouts checked | Current authenticated four-engine evidence, independently adjudicated affected and repaired controls, per-engine accuracy and resource results, signed independent recovery and EL9 |
| [Repair quality](defensive-research.md) | Pinned offline scorer and negative controls for the eight benchmark categories | No newly adjudicated cases. Require independent decisions and response grading for the 200-case target. No empirical quality score |

Do not promote either reviewed Grype snapshot, remove the live database bound or infer closure from trial receipts. S0, independent recovery, standards qualification and **all 17 external gates** remain open. Automatic publication and production deployment remain disabled.

### Actionable remediation · engineering evaluation

| Area | Observed or regression tested | Open |
| --- | --- | --- |
| [Repair planning](repair-plans.md) | Signed support windows, direct and transitive paths, backports, conflicting recommendations, workload controls, technology-specific checks and recovery guidance. Local public GHSA-9hjg-9r4m-mvj7 sample matched Requests 2.32.3 and boundary 2.32.4 without a CVE template. No supported target inferred | Broader approved publisher coverage and support verification, independent adjudication of 200 cases including edit quality and readability |
| Preview and campaigns | Exact edits against signed source hashes, compatible campaign grouping, owners, prerequisites and holds. Unconfined filter preview and scoped policy observations | General resolver and lockfile handling, complete application change sequencing, rendered policy and independent standards assessment, candidate execution and qualification |
| [Database resource review](feeds.md) | Read-only SQLite quick checks passed for two regression snapshots. The schema changed. Both expanded databases exceed the 2 GiB live worker cap | No activation or limit increase. Publisher, quota, runtime and independent S0 evidence outstanding |

All 17 external gates remain open. Neither automatic publication nor production deployment is enabled. EL9 qualification, independent recovery and signed per-engine before-and-after validation remain required.

### Transfer and intelligence qualification

Engineering evaluation on 2026-12-19 UTC. All 17 independent gates remain open. Publication and production deployment remain disabled.

| Area | Verified scope | Remaining qualification |
| --- | --- | --- |
| Transport | Local authenticated HTTPS, rotating credential, exact optional index, Docker schema 2 and OCI descriptors, one approved credential-free HTTPS blob redirect, cancellation, rejected substitutions, short reads and rate limit responses | Quay, Nexus, Artifactory and Harbor credentials and product labs, external object stores, rootless relay isolation, larger real UBI, Debian, Ubuntu, Alpine, Java, Python, Node and AI images |
| Size | Inert 71,349,248 byte spool, 71,331,328 expanded bytes and 18 layers. Inventory took 0.164 s with 70/70 MiB and 18 layers. Peak RSS 31,348 KiB for the whole local Go test process including generation and negative tests. Default limits and inadequate layer or expansion budgets rejected it | Measure under production worker quotas with representative content. This measures a file reader on Linux amd64, excluding transport and scanners |
| Review | Chromium, local PostgreSQL, two approved certifi package images, retained originals and conditional repair guidance. Native single-advisory result only. Public scope renewal staged three records | Complete source synchronization, independently adjudicated 200 cases, standards-specific evidence beyond the scoped Kubernetes checks |
| Feed review | Grype v6.1.11 public candidate ff36e349… passed the bounded archive and SQLite envelope checks at 242,295,689 compressed and 3,216,770,560 expanded bytes | Exceeds the active 230,000,000 byte compressed cap. No promotion. Require separate approval for schema, signature, freshness, decoder compatibility, disk and memory before changing production limits |
| S0 and recovery | Existing coverage remains partial | Independently approved databases and concurrent four-engine observations, signed per-engine inventory and coverage, vulnerable and repaired controls with accuracy adjudication, EL9 media and independent recovery and remediation verification |

### Next priority · S0 approved-image scanner execution

**Partial implementation, acceptance open.** [Console and operator procedure](approved-images.md).
The optional local worker verifies local archives or exact OCI transfers against a
platform manifest. Analysts can select any nonempty subset of Krino, Trivy,
Grype and Clair and request sequential, concurrent or adaptive processing. The existing
batch scheduler dispatches only selected providers. Imports remain independent.
The local PostgreSQL history retains partial observations and source hashes.

**Transfer and explanation evaluation · 2026-12-19 · schema 10 unchanged**

| Track | Current evidence and outstanding work |
|---|---|
| Authorized transfer | Tested with Chromium, PostgreSQL 17 and an authenticated disposable HTTPS distribution registry. Two repositories, four tag rows, two platform manifests. Cancelled a delayed batch, submitted both immediately and resumed after browser reload. No image tar was staged on the worker. Registry reader, relay and worker used test processes and sockets. The optional rootless transfer topology, private worker isolation, redirects to blob stores, distributed credentials and vendor products remain unqualified. |
| Advisory comparison | The older certifi 2024.6.2 image matched CVE-2024-39689. The 2026.11.20 comparison image had no match on this advisory. Coverage remained partial. The signed research test joined the upstream 2024.7.4 boundary. No exposure or closure was inferred. |
| Scheduling | TestRegistryPackagePair exercised 90 transfers with race detection, two images × 15 subsets × three modes in 12.44 seconds on one lab run. Native Krino ran with a single advisory when selected. The three other providers reported unavailable when selected. This measures scheduling and transport including negative cases, with no claim of detection accuracy or production throughput. |
| Evidence | Two encrypted archives matched exported snapshot names and were replayed before submission. Checked cancellation, tampering, missing originals, expired grants, substitution, rotation and cross-scope rejection. Originals are shared inventory plus reporting engine bytes. No per-engine inventory equivalence, trusted signer, independent coverage or remediation determination. |
| Intelligence and mitigation | Tested a scoped explanation and registry-to-task navigation. Signed review fields and restricted additional ecosystem comparisons have regression coverage. Full approved source synchronization, distribution-specific backports, independently adjudicated 200-case benchmark and comprehensive real-world comparisons remain open. |
| Acceptance still required | Independently operated scanner baselines and repaired pairs, current vendor feeds, signed coverage, EL9 guest media and resource qualification, recovery, private worker tests, production controls and all 17 external gates remain open. No publication or deployment authority. |

On 2026-12-18 a private Linux Chromium and PostgreSQL exercise submitted two
inert archives built from genuine certifi wheels. With only the approved
GHSA-248v-346w-9cwc record, Krino reported CVE-2024-39689 on 2024.6.2 and
no match on 2026.11.20. The other three providers were unavailable. Checked
the saved finding, mobile layout and existing import flow. Selection tests
cover all 15 subsets in three modes at the protocol boundary.

**Schema 10 evaluation, 2026-12-18.** A private Chromium run with PostgreSQL 17, two authenticated loopback registries and the optional local processor and worker selected eight tag rows across four repositories. They resolved to two separately staged certifi archives. Both delayed requests were cancelled before execution. Both adaptive requests finished after a page reload. The affected release linked to CVE-2024-39689, an exact GitHub and OSV boundary of 2024.7.4 from lab-signed records, and an open campaign under a planning hold. The other release had no match for that one advisory. No workload identity or independent closure was established. No live registry pull was attempted.

The PostgreSQL test upgraded through schema 9, rejected stale and other-tenant claims, reclaimed a dropped worker lease and bounded transport retries. It tests claim loss with a second database session. Power-loss qualification remains open. npm and Go range support has controlled parser tests only. Automatic enrichment is limited to approved records. Independent adjudication of 200 cases, EL9 remediation, private isolation, original scanner retention on this path, and the real four-engine accuracy trial remain open. All 17 external gates remain open. Automatic production deployment and publication remain disabled.

[Rootless CI](https://github.com/radmike78/scanner/actions/runs/50306056575/job/155171983709)
ran the analyst API through the optional worker on the inert minimist pair.
[Dispatch regression](https://github.com/radmike78/scanner/actions/runs/50306514454/job/155173563006)
exercised each real engine alone and the four-engine concurrent and sequential
modes in the new worker. That separate test used only the fixed synthetic
advisory and bypassed the browser. It establishes adapter compatibility on
those fixtures only. The four-engine real-feed console trial remains open.

Before accepting S0, run all four individually and concurrently with approved
current databases, authenticated Clair and PostgreSQL, record actual overlap
and resources, check disagreements and cancellation, independently verify encrypted
originals and signed coverage and repeat with independently adjudicated pairs.
Registry discovery alone grants no authority to pull. Keep the [private
handoff](s0-acceptance.md), independent closure and all 17 external gates open.


Status applies only to the named evidence. **Not started** means the stated
work has no implementation evidence. **Implemented** means code exists.
**Tested** means scoped local tests passed. **Validated** requires recorded
acceptance checks for the specified environment. **Merged** requires a main
commit. **Blocked** identifies an external dependency or unresolved gate.
A merged feature can still have open release work. For the precise merge
state of changes after PR #1, use the repository's linked PR and merge log.
No test waivers, public distribution, license changes or automatic production
remediation are authorized.

## Independent qualification follow-up to PR #102

**Engineering trial only · 0/17 external gates closed.** See [administrator decisions](administrator-acceptance.md#current-evidence-and-next-decisions), [storage and reader constraints](grype-storage-review.md) and [two-role build review](image-qualification.md#approve-the-coordinated-python-candidate-in-chromium).

* The public runner exercised 15 nonempty selections in two modes on two controlled images. All 60 executions used synthetic advisory data. The separate authenticated registry exercise used genuine certifi wheels and a single historical native advisory. Coverage was partial. Neither exercise measures independent detection accuracy.
* The hosted Chromium review released a real coordinated Python build and inspected recorded results. Application success, recovery and lab signatures do not establish security closure. The local tenant path still needs a single approved, current registry and workload association carried through the isolated builder, independent three-phase scans and separate reviewer. No independent qualification, production approval or publication follows from these tests.
* The offline store enforces existing limits. No live Grype activation. Full cold and warm resource tests, private isolation, authenticated current feeds and EL9 remain pending.
* **0/200 independently adjudicated here.** [Twenty intake questions](qualification-intake.csv) have no labels. A separate custodian must bind unique artifacts and environments and supply the listed comparators. Freeze expected outcomes with an independent adjudicator before showing operator observations. A distinct blinded reviewer grades all 16 dimensions, retaining incorrect, ambiguous and unanswered cases. Use the existing scanner_benchmark.py --remediation scorer with separately pinned evidence. Intake questions cannot enter the numerator.


## Kubernetes product sequence

The following table records the earlier Kubernetes priorities and acceptance targets. Use the [current workstreams](roadmap.md#evaluation-engineering) for development order. The detailed requirement IDs, historical decisions and [17 administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) remain binding. PR numbers follow GitHub allocation. The prior image-verification PR used #88. No work here enables source patch generation, customer publication or production rollout.

**Core** covers Kubernetes, container applications, OCI registries and AI/ML workloads including GPU infrastructure. **Platform integrations** cover OpenShift, Tanzu, NKP, Rancher and managed Kubernetes. **Future** covers KubeVirt and containerized VMs. **Deferred** covers further standalone VM, Windows and physical server expansion. Preserve implemented capabilities, tests, pending EL9 qualification and constrained guest limits. Maintain standalone Podman evaluation, disconnected operation and the existing license.

| Order and ownership | Current state and reuse | Evidence to advance |
|---|---|---|
| Foundation · product and engineering | Implemented CLI selection for saved evidence and per-source regression renewal at 5f031521b2d6b52cab948e4faedb82d4f68561bd. [Architecture and reuse](architecture.md#kubernetes-product-boundary). | Exercise 15 nonempty sets with full and missing runs, reject unexpected scope, retain partial status and historical defaults. Verify both archives, parent rollback guard and signed offline transfer. |
| Registry and profiles · ENGINE, JOBS, FEEDS | Partial. [Read-only discovery, profile scheduling and history](registry-profiles.md) implemented for metadata and saved imports. Cloud identities, workload bindings, live dispatch and vendor qualification remain open. | Test simultaneous authorized registries, denied listing with manual scope, CA and credential rotation, rate limits and tenant separation. Test each subset in three modes, resource exhaustion, cancellation, recovery and stale feeds. Separately require independent four-engine affected/fixed trials under [S0](s0-acceptance.md). |
| Hierarchical interface · UX, REPORT | [Evaluation path](registry-profiles.md#follow-a-finding) connects platform manifests, saved history, components, priority, consequences and campaign tasks. Verified dependency graphs and live workload coverage remain open. | Browser tests for one, many, all and digest selections through remediation. Verify counts, unknown and partial coverage, search, paging, keyboard access, mobile widths, history and cross-tenant denial. |
| Context and priority · INTEL, REPORT | Partial. [Scoped risk review](contextual-review.md) connects signed pod inventory, reviewer evidence, priority, conditional consequences and campaign holds. Independent acceptance pending. | Review sources per consequence, disagreement, exposure, privileges and verified controls. Test priority explanations, configurable SLAs, protective actions, investigation, monitoring, acceptance expiry and urgency without a fix. |
| Optional AI intelligence · assistant and security reviewers | Research only beyond existing bounded assistant. [Research and governance](defensive-research.md). | Demonstrate deterministic parity with AI disabled, bounded authorized data access, grounded citations and denial of injection, secret leakage, privilege escalation, stale evidence and revoked jobs. |
| Remediation and assurance · VERIFY | Controlled builds and application replay demonstrated. Customer repair, independent closure, signed candidate publication and retrieval pending. | Compare least-disruptive vendor, backport, dependency, base, upgrade, removal and reviewed repair options. Preserve original. Require independent security and functional checks, failure quarantine, recovery, signing and distinct human approval. |
| AI workloads · AI and GPU lab | Partial evidence interfaces and CPU trial. Model and GPU acceptance open. | Verify software, provenance, model digest, tools, identities, storage and isolation separately from behavior. Test initialization, inference tolerance, latency, throughput and memory on named CPU/GPU, framework, CUDA and driver combinations. No automatic weight changes. |
| Continuous defense · fleet and operations | Scheduled inventory review and notifications exist. Registry and environmental event integration incomplete. | Replay manual, scheduled, tag/digest, threat, KEV, workload, control, exception and patch events. Require one durable owner notification per policy change, reconsider mitigations, preserve history and test recovery. GitOps changes require independent authorization. |
| Commercial qualification · independent reviewers | Blocked. Helm and evaluation profiles are subject to external validation. | Complete the [200-case target protocol](defensive-research.md#governance-and-comparison-protocol), measured scale tests and all external gates. Include disconnected restore, signed distribution, consent, legal review, independent security testing and supported upgrade/rollback. |

### Continuous public research and package review · 2026-12-18

- PR #93 merged at `87969e797ec867a48ff6cd0956c3ba73bb6bbd29`. Eight active post-merge jobs passed. Worker isolation and offline advisory regression skipped.
- [Signed supplements and fleet replay](intelligence-explanations.md#compare-advisory-versions-and-watch-renewals) extend the existing review and watcher. [Schema 9](platform-storage.md#research-migration) adds durable rollback checks. Assessment readers receive only relevant public records. The processor remains offline. Operator approval is required.
- Controlled tests exercised five release comparisons across Debian OpenSSH, Maven Log4j and PyPI certifi using retrieved public records, authenticated browser navigation using synthetic workload evidence, PostgreSQL rights, fleet escalation, duplicate prevention, restart replay rejection and omitted records. Two independently retrieved public bundles exercised renewal with reordered OSV keys and changing NVD response timestamps using a disposable signing key. PostgreSQL accepted the renewal and rejected replay after a fresh cache. These results establish interoperability for those records. They do not validate an actual installed backport or an independently reviewed disposition.
- Next verify vendor origin, binary-to-source provenance, alternate names, complex version constraints, VEX conflicts, superseded fixes and signed revocation with independent fixtures. Measure renewal at enterprise scale and adjudicate the 200-case corpus. Registry replay is on read. The scheduled watcher covers signed file inventories. Other distributions, continuous registry refresh and automatic global source coverage remain open.
- Preserve the live S0 handoff, independent closure and recovery, private worker isolation, EL9 acceptance, offline transfer and all 17 external gates. Trivy and Grype approval procedures and the oversized Grype hold remain unchanged. No publication or deployment authority.

### Vulnerability explanations handoff · 2026-12-18

- PR #92 merged at `5940f3fe7f2df1ff0863643d0ffec4087011313f`. Eight active post-merge checks passed. Worker isolation and offline advisory regression were skipped.
- [Public evidence and explanations](intelligence-explanations.md) extend the existing rank, signed placement, assessment views and campaign replay. Bounded public CVE staging, optional NVD and pinned KEV/EPSS projections, signed offline intake, a shared index, conditional resource effects and twelve expandable terms are evaluation features. The existing PostgreSQL assessment and decision records remain authoritative. Public revisions live in an administrator-controlled archive.
- Controlled tests use real public records and simulated application evidence. The Debian regression uses a documented vendor version with an ephemeral reviewer. No genuine affected workload, publisher trust chain, independently adjudicated benchmark score or verified repair is established by these tests.
- Next engineering work covers durable cross-restart anti-rollback and revocation, explicit fleet replay on renewal, versioned explanation history, independently validated vendor, distribution, OSV and GHSA synchronization, VEX and package alias reconciliation, and testing at enterprise inventory scale. The staging command requires scheduled operator invocation and approval. No automatic external research from tenant findings. Retest provider licensing, air-gap transfer, disclosure controls and readability with independent reviewers.
- Keep S0 live selected-image scanning, independent closure and recovery, private worker isolation, EL9 and all 17 production gates open. The existing Trivy and Grype renewal process and Grype v6.1.11 hold are unchanged. Production publication and deployment remain disabled.


### Contextual review handoff · 2026-12-18

- PR #91 merged at `bae298f5255569cb0b739215763ef8697f0927fe`. Eight active post-merge jobs passed. Worker isolation and offline advisory regression were skipped. Schema 8 and prior operator obligations remain in effect.
- Implemented a per-association read-time assessment under the existing local analyst authority. The authenticated pod inventory and separately signed review bind one placement to an exact registry capture link, digest, platform and snapshot. Display observed scope separately from reviewer testimony and scanner claims. Losing context requires reassessment. The original observation remains available.
- Regression evidence includes synthetic placement, priority, VEX, backport, control and disagreement tests, PostgreSQL migration, tenant isolation, recovery and a Chromium exercise with two authenticated disposable HTTPS registries, lab keys and synthetic reports. These tests do not establish customer workload accuracy. [Two public case candidates](defensive-research.md#evidence-intake-for-blind-review) await independent adjudication.
- Open engineering work includes automated live revision invalidation, concurrent deployment contexts per link, signed dependency graph and effective RBAC collection, automated publisher and vendor build verification, placement-specific fleet deadlines and durable historical context retrieval. Revalidate the manual pin administrator and trust rotation, genuine pod inventories, externally signed assessments, mitigation effectiveness, analyst isolation and authentic disconnected operation in the private lab. Review authorized Trivy and Grype pins under [feed policy](feeds.md). Grype v6.1.11 remains held.
- [S0](s0-acceptance.md), independent remediation closure, EL9 media, private worker isolation and [17 external acceptance gates](administrator-acceptance.md) remain open. No production changes or publication. Review evidence with the workload owner before the optional grounded AI milestone.

### Registry evidence and remediation handoff · 2026-12-18

- Analyst workflow implemented on [schema 8](platform-storage.md#registry-review-migration). Reuse saved report replay and the decision ledger. Keep image aliases, unique CVEs and finding instances distinct. Evidence marked synthetic can illustrate navigation only. Neither a digest match nor scanner agreement proves applicability.
- Explicit analyst associations require a completed, replayable single-image report under a matching profile and a current server-side descriptor. Offline JSON, unprofiled reports and mismatched subjects do not contribute to registry counts. Live scanner authorization and independent trust remain separate. Tested the 7 → 8 migration, competing writes, SQL budget and revision substitution, tenant denial, tag movement, loss of repository permission and direct download denial.
- Local Chromium exercised two disposable authenticated HTTPS registries and PostgreSQL with synthetic observations. Checked repository selection, one digest under multiple tags, partial scope, an unmatched index, captured component and CVE, and the matching task dialog. Conflicting proposals withheld the test request. A separate review request persisted across reload. Reviewed desktop, tablet and phone layouts. This exercise supplies no evidence of live vulnerability discovery.
- The public Trivy regression snapshot was renewed through 2026-12-19 19:11 UTC with matching publisher and mirror content. The previous Grype pin remains in force through 2026-12-21 06:19 UTC. Its oversized replacement is still blocked. These dates govern test data only.
- Limitations include reliance on the trusted tenant manager for capture authenticity, synchronization delay for external revocation, no per-user repository ACLs inside the local analyst role, no mass association, no independent determination of vendor applicability or scanner freshness. The standalone quickstart has no provisioned registry identity. A private operator must validate genuine customer-approved reports and a provisioned reader with rootless deployment. Repository owner should confirm branch protection and required Gosec status before release. No repository settings changed.
- Next work should establish trusted workload and dependency relationships, independently reviewed applicability and context for each consequence. Keep [S0](s0-acceptance.md), private isolation, independent assessment and [all 17 administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) open. Production deployment remains disabled.

### Registry and profile handoff · 2026-12-17

- Tested two authenticated disposable HTTPS registries, metadata filtering, tag changes, manual scope, rotation, revoked access, redirect refusal and untrusted CA rejection. Distribution 2.8.3 served five repositories across multiple pages to the compiled reader. No commercial registry, federated identity or production interoperability claims.
- Schema 7 PostgreSQL tests cover profile persistence, tenant denial, per-connection timers, scheduled results, duplicate prevention, lease recovery and restore. Chromium covered selection, digest deduplication, saved scope, a missing selected report and retrieval. The three execution modes schedule decoders. Live scanner selection, live resource enforcement, verified shared acquisition and independent assessment remain open.
- Next engineering work covers scope inheritance with trusted workload identity, controlled new-digest and intelligence dispatch, job-level blocked/outdated states, multi-platform fleet navigation and independent registry qualification. Keep the [S0 handoff](s0-acceptance.md) and **all 17 external gates** open. Production deployment stays disabled.
- [Offline archive review](feeds.md#review-an-oversized-regression-candidate) verified the new Grype archive checksum and expansion. Promotion remains blocked. Trivy origin and mirror returned the existing pin at review time. Require a genuinely newer verified layer before renewal.

### Foundation handoff

- [Saved imports](unified-reporting.md#select-expected-scanners) remain unsigned. CLI scope changes no execution policy. Require independent package scope, installed version and explicit disposition through original report replay. A proposed fix or absent observation cannot establish a fixed candidate. See the [engineering handoff](s0-acceptance.md#engineering-handoff-for-selected-image-execution).
- Public **regression only**. The refreshed Trivy layer expires 2026-12-18 13:12:33 UTC. Grype v6.1.10 remains pinned through its exclusive five-day cutoff 2026-12-21 06:19:50 UTC. On December 17 the active Anchore listing changed to v6.1.11 with a 241,821,287-byte archive above the 230,000,000-byte limit. Block that replacement pending separate compatibility, resource and private regression review. Recheck clocks at use. No active customer feeds were changed.
- Foundation tests on 2026-12-17 passed lint, 58 Go packages, 41 Python tests and the two-pass Gosec gate with 13 existing dispositions and zero unresolved alerts. The signed transfer used a disposable test key. Hosted workflows and independent acceptance have different scopes.

## Image trial verification · 2026-12-17

[PR #87](https://github.com/radmike78/scanner/pull/87) merged at d4d408d686e8225765865f41d4f556bde3c8008b. Main validation and local evaluation passed. The private worker check was skipped.

[PR #88](https://github.com/radmike78/scanner/pull/88) merged at 79d2762d1ecdc2d3c1d4a046f6b5bcb94049756b after 11 active checks passed. Two private workflows were skipped. The [final container run](https://github.com/radmike78/scanner/actions/runs/49991079967) checked eight OCI layouts across four trials in 20.50 seconds. Three application passes were held for security assessment and one regression quarantined. Original replay passed all four. No CVE closure. [Operator guide](image-qualification.md#independently-check-the-oci-image-bytes).

| Scope | Evidence and remaining acceptance |
|---|---|
| Feed maintenance · tested | 4420743dcc54ae241375b4fda723f99981a37aef. Verified GHCR and mirror agreement, archive hashes, Trivy embedded clock and Anchore listing. Signed disposable offline handoff and readback succeeded. Trivy expires 2026-12-18 01:08 UTC. Scheduled review does not activate a replacement. |
| OCI layout and inventory replay · demonstrated | [Run 49990494034](https://github.com/radmike78/scanner/actions/runs/49990494034) at 261d2006444fc9c188b07a57f2ac7a9e04bc20e6 checked compressed and expanded layers for four original/candidate pairs. Rejected seven altered, missing, linked or swapped inputs plus 17 existing invalid packets. Timings including signed review were 2.250, 1.073, 0.777 and 0.778 seconds for Debian, Ubuntu, Alpine and deliberate failure. |
| Application integrity · implementation and regression coverage | Verify the signed probe pin and exact permitted profile in the last layer. Final PR head 1d8b88bd674bf54233bf1f778e578e6ffce9eebd passed the hosted trial. Private advisory and worker isolation workflows require authorized private infrastructure. |
| Qualification · open | Historical receipts cannot qualify without actual layers. No independently completed live scanner, release-signing, human approval or deployment acceptance. Retain all 17 gates and the remaining Linux requirements. |

## Container trials · PR #87 · 2026-12-16

[Operator instructions, exact inputs and acceptance handoff](image-qualification.md).
From ec481ddbbf2fce20a8bd8687ae4c54e8597df5de. Engineering evaluation only.

| Scope | Evidence and limits |
|---|---|
| Rootless source rebuilds and local application recovery · demonstrated | [Public lab run 49908251742](https://github.com/radmike78/scanner/actions/runs/49908251742) at a1dc4637b18d4794eaf66f4c3ec8f731cb417c35. Debian passwd, Ubuntu parent and Alpine certifi, Linux amd64. One deliberate classifier regression quarantined and original retested. All four withheld for independent assessment. |
| Measurements · controlled lab | Two workers, four trials in 19.453 s, 0.206 trials/s, 37.77 child CPU seconds, 221648 KiB largest child, 267857920 retained bytes. Candidate builds 1.168/0.365/2.823 s respectively, Syft 1.998/1.856/1.377 s. Four seconds for fixture signing and attestations. No aggregate container peak, live scan or capacity claim. |
| Integrity · tested | Original signature and two CycloneDX attestations per pair. Replayed genuine receipts and rejected 17 invalid packets. Offline Chromium, 16 viewport/case checks at 320–1280 px after template fix. Existing PostgreSQL worker recovery, isolated restore, 1000 inventories across two tenants and notice restoration passed locally. These are separate fleet regressions. |
| Integration · implemented with limits | 9ca8fad2dab75bb4f2d651714f4ebb018d15293d adds comparison UI, shared-digest planning and Runner dispatch. 0f601c35b25633827eb3e45c76b8b92202e1361c corrects Runner start-event accounting and adds independent review and detached evaluation approval verification. See exact [PR checks](https://github.com/radmike78/scanner/pull/87/checks) for final revision results. No live release signatures or approved artifacts. |
| Partial or blocked | Restricted sources, fixed test application and local tenant journal. Need customer source and registry authorization, portable archive transport, broader lockfile and OS adapters, runtime and secret checks, sustained concurrent recovery under quotas, durable platform candidate queue and end-to-end browser retrieval. Require owner profiles, independently operated controls and fresh signed four-engine assessments of all three phases, disconnected transfer acceptance, separate release and approval keys. |
| Retained gates | S0 live four-engine customer image assessment, private worker isolation, EL9 and independent recovery remain open. All 17 administrator gates still apply. GPU/CUDA, AI patching and production deployment are outside this delivery. No license change. |

## Independent Linux qualification · PR #86 · 2026-12-16

Base `fa11a11637e2e3151970c86f2ccd4e53edd23473`. Guest dispatch
`bcba866492658a1437e0b1370f1712c1cfacf072`, qualification
`a540c9eedcd094183df707350d36cb2ba9227185`, content-addressed index
selection `c7322e76a1e744393225157a312003b760257565` and manifest
assembly `3211b547e26aa6c879e78a9d57ef3581d29ca9bd`.
[Operator and engineering handoff](guest-qualification.md) ·
[Hosted Debian and Ubuntu execution](https://github.com/radmike78/scanner/actions/runs/49841505103).

| Requirement | Observed result | Open work |
|---|---|---|
| Hosted dispatch | [Debian 13](https://github.com/radmike78/scanner/actions/runs/49837357662/job/153561287474) passed real Krino, rootless Podman, Ansible Runner, QEMU, HTTP/SQLite, service restart, second boot, restoration and replay rejection with a signed test plan. 157.15 s total, 61/42/49 s per boot. | No deployment authority or proof of CVE closure. |
| Powered-off disks | Local direct Runner and QEMU, Debian passwd 1:4.17.4-2+deb13u1 → 1:4.17.5-0+deb13u1. 574.96 s elapsed. Syft 1.57.2 and dpkg matched 322 rows per disk, no other version change. A separate incorrect application count blocked the updated guest and recovery passed (445.45 s total). | Local lab used no Podman or independent signer. Restore means fresh baseline, not production data recovery. |
| Distribution qualification | Local Ubuntu 24.04 wget trial exceeded the 390 s boot limit, quarantined. Fresh recovery boot passed. Hosted Ubuntu initially rejected a mismatched rolling index. Fetch by signed digest with exact-match fallback. See hosted job above for the separate retry. | EL9 blocked. Rocky and AlmaLinux generic images reviewed here advertise 10 GiB, above the 8 GiB limit. Supply approved compatible media and keys. |
| Independent validation | Signed fixture regression exercised seven classifications, expiry, role separation, test failure, performance limits, missing or replaced evidence. Review-only dashboards tested offline at 1280, 768, 390 and 320 px for both Debian outcomes. | Require independently administered three-phase captures and signed security and recovery results. No live four-engine acceptance or automatic fleet closure. |
| Regression | `make lint`, `go test -count=1 -p 1 ./...` and race variant passed 58 packages, Python discovery 34, feed pins valid, affected race tests and staging retested. Gosec v2.30.0 checked 239 files with 13 reviewed sites and zero unresolved. PostgreSQL 17 disposable fleet test with data directory on tmpfs passed worker recovery, tenant boundaries, backup, restored alerts and tamper checks. 1,000 synthetic fleet inventories across two tenants in 42.223 s, 3,000 notices, zero repeats during concurrent guest load. | Database timing measures fleet processing only. Private qualification files remain external. Keep all 17 administrator gates open. |

## Disposable Linux guest trials · 2026-12-16

Base PR #83 merged at `f621437f1ba82d963d98834378ef348da01a503d`.
Implementation `37d817e5cc2fe916ec5100c35619a475ec338883`.
[Operator procedure, trust boundaries and acceptance](../deploy/automation/guest/README.md).

| Requirement | Internal evidence | Remaining acceptance |
|---|---|---|
| Debian APT | Ansible Runner 2.4.3, Core 2.21.7 and QEMU TCG with no network. Debian 13 genericcloud amd64 20261209-2687, SHA-256 `003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0`. Verified trixie-security InRelease, Packages.xz and local passwd package, 1:4.17.4-2+deb13u1 → 1:4.17.5-0+deb13u1. DSA-6714-1 covers source package shadow. A separate powered-off disk comparison found one changed package in 322 and unchanged login.defs. | No claim of binary vulnerability applicability or CVE closure. Verify the guest image provenance independently. |
| Restart and recovery | Replaced journald invocation, wrote and read journal records, booted the updated overlay, booted a new overlay from original and reproduced inventory, configuration and health. 376.968 s wall time. An initial result was quarantined until ordered Runner start and finish events were validated. The final separate negative run required an absent health marker, blocked at restart, restored the baseline and remained quarantined in 268.734 s. | Same lab trust boundary. Require independent security, service and application tests, data recovery and interrupted worker drill. No performance target inferred. |
| Authorization and fleet | Signed host and permit controls, replay, wrong stream, dependency drift, health failure, recovery mismatch, incomplete evidence and tenant binding tested. Private dashboard accepts an explicitly supplied signed result. | The real offline lab invoked the Runner directly. End-to-end signed permit dispatch through rootless Podman, private dashboard intake with actual customer approvals, live job monitoring, approval routing and option comparison remain open. |
| Ubuntu and EL9 | Separate source, stream, signature and offline APT/DNF transaction paths. Scope tests only. | Require approved Ubuntu 24.04 and EL9 guests, authorized package repositories, vendor key and advisory review, live restart and recovery. Do not use an inert package result as guest evidence. |

The follow-up to PR #84 binds the fleet artifact digest separately from
the short guest ID. The approver must establish that mapping. Signed
receipt intake, an edited guest ID and artifact substitution are covered
by `go test ./cmd/krino-platform ./internal/automation`.

Local checks included `make lint`, `go test -count=1 -p 1 ./...` and its
`-race` variant (58 packages each), 34 tests with
`python3 -B -m unittest discover -s scripts`, and the optional Debian
`test_inputs.py -v` with five rejected substitutions. Builder staging and Runner preflight passed.
Gosec v2.30.0 checked 236 files with 13 exact reviewed sites and zero
unresolved alerts. The G204 review
retains the absolute executable, no shell, bounded input and output,
controlled environment and deadline. Only the guest exchange has the longer
Podman deadline. Production remains disabled. All 17 external gates and
independent live scanning remain open.

## Scheduled fleet reassessment · 2026-12-16

[Operator instructions and limits](software-assurance.md#monitor-a-fleet).
Base PR #82 merged at `51ae065fa40cce008c05ff57d40095cef9aca88b`.
Implementation `ad4331cb1d369a2aa4132f73c6421d3c9aaab8d9` and additional
worker recovery regression `664804fcdf712691bdaef4e720db4981f68b56d5`.

| Requirement | Internal evidence | Remaining acceptance |
|---|---|---|
| Tenant fleet scheduling | PostgreSQL 17.12 schema 6 and existing worker queue. `scripts/test_platform.sh local fleet` processed two tenants, ten applications per tenant, 500 distinct synthetic inventory identities per tenant. A 30-second poll retried two delayed inputs without duplicate jobs and stopped on SIGTERM. `scripts/test_platform.sh` additionally exercised signed job handoff, stale lease rejection and reprocessing by another worker. | Validate customer policies, administrator key rotation and sustained operation with realistic inventory sizes. One independently reviewed signed decision per baseline. No automatic inventory discovery or upstream advisory matching. |
| Campaigns and alerts | A new signed review changed priority and proposed patch while retaining the earlier clock. The fleet drill recorded 1,500 notices per tenant and zero on replay. All blue notification batches matched after authenticated restore. Console assignment and independent exception grant kept the original SLA and hold. UTC expiration and missing evidence tested in TestFleetPolicyAndClock. Larger audit histories exposed a fixed-line tamper fixture. The drill now changes the 400th matching fixture and checks the mutation before expecting rejection. | Operators must manage policy files, restrict access to exports and retain cursors. External delivery and independently verified remediation remain open. |
| Risk dashboard | The reader exported 500 actions in 2.481 s. Offline Chromium verified coverage, evidence drill-down and layout at 1280, 768, 390 and 320 CSS pixels. | Point-in-time export. Revalidate before use. No new management endpoint or authorization. |
| Scale measurement | Two concurrent workers and two managers processed 1,000 signed updates in 10.997 s including persistence of notices (90.93 inventories/s). Child CPU 13.708 s, sampled summed RSS 76,544 KiB, database growth 9,256,960 bytes, WAL 11,511,176 bytes, zero deadlocks. | One observation per synthetic inventory. Seeding, repeat checks, restore and HTML generation timed separately or excluded. Local Unix sockets. CPU and memory exclude PostgreSQL. No production capacity or live scanner performance claim. |

All 17 external gates remain open, including S0 live four-engine scanning.
Earlier single-inventory limitations below describe the historical PR #82 scope.

## Signed software review updates · 2026-12-16

Base [PR #81](https://github.com/radmike78/scanner/pull/81) merged at
`9a54d2258ce5f7cb1082062b668e3e2381a5ab99`. Its clean-clone hosted
rootless Podman test confirmed inventory search and persistence after restart.
The public maintenance check passed a manual dispatch outside the renewal
window. Scheduled replacement and the optional draft PR path still require
operator observation. All 17 external gates, including S0, remain open.

| Scope | Internal test evidence | Remaining requirements |
|---|---|---|
| PostgreSQL file review | Schema 5, tenant and parent binding, serial append, immutable decisions, job and audit history. `scripts/test_platform.sh` on disposable PostgreSQL 17.12 tested upgrade, races, wrong signer, tenant isolation, stale decisions and replay. | External DBA upgrade and recovery acceptance, key custody and rotation. A restored database still needs an independently retained checkpoint. |
| Continuous updates | [Private acceptance](software-assurance.md#reproduce-the-private-acceptance-test) ran `scripts/test_platform.sh local software`. A running manager picked up a signed decision after the empty first poll. The worker processed a real Syft 1.57.2 certifi wheel inventory and two imported observations from the existing lab trial. Cosign 3.1.6 used a disposable reviewer key. Repeating the same signed decision created no job. Restored status matched byte for byte. | One configured baseline per watcher. Requires externally adjudicated observations and independent feed review. Fleet-wide discovery, external notifications, independent rescanning and automatic closure remain open. |
| Campaign and status | A single held campaign retained four coverage gaps. Tests distinguish a generic proposal from a reported vendor backport. Offline Chromium checked signer, change notices, reported upgrade and coverage at 1280, 768, 390 and 320 pixels. | Support dates and fixes are reviewer statements. Vendor confirmation, automatic cross-version reopening, independent patch assurance and release signing remain open. No production deployment. |

## Software inventory and assurance · 2026-12-16

Base [PR #80](https://github.com/radmike78/scanner/pull/80) merged at
`7a39debca2d2fae39d692dfaa30d1df01e63cabf`. [Evaluation instructions](software-assurance.md)
cover the file profile and the separate trust decisions. No production gate closes here.

| Scope | Implementation and local evidence | Open work |
|---|---|---|
| File SBOM | Tested Syft 1.57.2 on original certifi 2024.6.2 and 2026.11.20 wheels. Both imported individually and together as Syft JSON, SPDX 2.3 and CycloneDX 1.7 for each artifact. An npm lockfile preserved two packages and one dependency. | Larger inputs, other platforms, container inventory and independently measured completeness. |
| Private signatures | Cosign 3.1.6 test keys, signed blobs, signed CycloneDX predicates and disconnected Krino verification passed. Changed bytes, altered predicate, wrong signer and swapped attestation rejected. | Independent cryptographic review, release authorization, protected signing service, actual release image and binary signatures. |
| Inventory history | Existing results storage plus catalog search and component drill-down. Chromium passed desktop and mobile with real generated reports and intercepted catalog transport. Hosted Podman persistence test added. | Hosted persistence passed in PR #81. See signed updates above for scoped review status and support dates. Larger tenant catalogs and trusted artifact publisher status remain open. |
| Reassessment | Signed external review of stored inventory produced a new results version and partial findings. Tests reject stale, crossed and replayed input against the supplied prior version. Missing observations remain inconclusive. | See signed updates above for latest-version enforcement and per-inventory notifications. Fleet-wide detection and cross-version reopening remain open. |
| Trial assurance | Local Ansible Runner lab upgraded and restored the two pinned wheels. `scripts/test_supply_chain.sh` bound observations to the SBOM pair and rejected the deliberate failed trial and reversed pair. | Independent isolation, full security delta, protected trial identity, approval and release signing. S0 four-engine selected-image scanning and all 17 external gates remain open. |
| Maintenance | Both current archives passed `python3 -B scripts/feed_lock.py stage DIR --check-parent`. Renewal window, unchanged and stale candidate tests passed. | Administrator opt-in to draft PRs, observed hosted schedule and private regression for each replacement. |

Local checks included `make lint`, `go test -count=1 -p 1 ./...` and the same
with `-race` (58 packages each), 31 Python tests, and offline dashboard tests
at 1280, 768, 390 and 320 px. After tightening file identity checks, reran
affected Go packages with race detection, vet and private acceptance. The
initial reviewed-file hash mismatch was a registry verifier comment edit.
After review and pinning the additional subprocess caller, the two-pass
Gosec v2.30.0 gate checked 228 files, 13 existing sites and zero unresolved alerts.
No raw private reports, test keys or database archives enter public CI.

## External assessment and isolated trial review · 2026-12-16

| Scope | Status and evidence | Outstanding acceptance |
|---|---|---|
| [Consolidated import](unified-reporting.md#combine-separate-reports-for-one-image) | Implemented and locally tested at `ce7d02df05970c8c305360bd040267e8fffd942a` on the PR #79 branch. Four scanner files, two inventory formats, product-level OpenVEX, XCCDF and OVAL. One synthetic CLI set produced five observations, two instances, one proposal conflict and four incomplete runs. | Authenticated Podman workflow requires the hosted browser gate. Require site-specific exporter compatibility review. No independent accuracy claim. |
| Intelligence and lab review | Recognized CWE and CVSS context feeds existing explanations. Separate offline certifi upgrade and intentional health failure restored the baseline. Handler replay returned unverified and blocked respectively. Debian 13 non-root Ansible/apt scratch test restored the prior revision after a candidate permission change. | No authority to patch an imported image. DNF resolution requires EL9 testing. VM transactions, vendor backports, service restarts, reboot, independent reassessment and recovery remain open. |
| Feed integrity | `a2c90eed72939a8a2178e59f776b697e5f21daea` replaces an expired regression pin. `python3 -B scripts/feed_lock.py propose DIR` and `stage DIR --check-parent` verified both archives. Trivy expires 2026-12-17 01:11 UTC. | Recheck at use time. This snapshot cannot establish live workload coverage or ongoing freshness. |
| [S0 handoff](s0-acceptance.md#engineering-handoff-for-selected-image-execution) | Partial. Inventory, synthetic comparison, imported observations and signed image policy validation remain distinct. | Authorized worker implementation and reviewed workload trials are outstanding. All 17 administrator gates remain open. |

Local validation used `make lint`, `go test -count=1 -p 1 ./...` and
`go test -race -count=1 -p 1 ./...` (57 packages each). The first race
build overlapped creation of the review handler. The completed tree passed.
`python3 -B -m unittest discover -s scripts` passed 30 tests with local
socket permission. Gosec 2.30.0 checked 224 files with 13 exact reviewed
sites and zero unresolved alerts. `python3 -IB deploy/automation/test_package.py`
passed the private dpkg and rollback tests. `scripts/console_browser.py`
passed at four widths. Chromium replayed recorded HTTP handler responses
at two widths. No local Podman, disposable VM or independent verifier was
available. Keep private trial receipts and scanner reports out of public CI.


## Integration roadmap

Historical dependency mapping. Follow the [current product sequence](#kubernetes-product-sequence) for delivery order. S0 remains mandatory for live scanner acceptance and independent closure.

2026-12-15 · [Package audit and gaps](assessment-gap-analysis.md) · [Architecture and proposed UI](governed-remediation.md) · Proposed decisions on [evidence and AI](adr/001-evidence-decisions.md), [assurance](adr/002-patch-assurance.md) and [lab authority](adr/003-lab-authority.md).

These rows extend the existing matrix IDs. They do not replace earlier requirements or open a release path. **Hold deployment.** Complete [S0](#s0-image-integrity-and-private-benchmark) before broad feature work.Each later phase requires the preceding evidence and an explicit review. A passed test, signature or prior review cannot authorize an automatic merge or production action.

| Phase and existing IDs | Status and dependency | Testable exit criteria and reviewer |
|---|---|---|
| S0 · P0 ENGINE, FEEDS, JOBS, BENCH | **Partial, first dependency.** PR #71 merged at `b86c324`. Fixed synthetic pair and service checks passed. Authorized workload orchestration, live feed acceptance and independent measurements remain open. Requires the private scanner lab and trusted current feeds. | Independent detection and performance assessors sign the [scanners gate](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates). Same platform digest for native, Trivy, Grype and Clair with PostgreSQL. Preserve reports, versions, feed identity and actual overlap. Require independently adjudicated affected/fixed pairs, backports, OS, language and architecture coverage, precision, recall, FP/FN, repeated serial/concurrent cold/warm timings, CPU, aggregate peak memory, disk and network within preregistered budgets. Exercise stale feeds, cancellation, failed runs and partial inventory. No missing evidence may yield clean status. |
| S1 · P0 RISK, REPORT, HISTORY | **Partial.** Existing Go decisions and signed portfolio checks. Unified six-state assessment and downstream impact projection proposed. Depends on S0, authoritative inventory and evidence retention. | Detection lead and application owner verify every state, unsupported analysis, missing versus zero EPSS, conflicting VEX, stale control, shared advisory lineage and cyclic dependencies. Replaying a decision with pinned inputs reproduces it. Show every disagreement, uncertainty and deadline. No downgrade solely for lack of a patch. |
| S2 · P0 ACTION, SUPPLY and P1 VERIFY | **Partial.** Plans, rebase comparison and manual proposals exist. Signed candidate revisions and provider adapters unimplemented. Depends on S1, supported streams, sources and legal review. | Maintainer and supplier reviewer validate each change family, shared action counts, transitive regressions, ownership and rollback. Deny unsupported custom backports, altered source, expired entitlements and provider replay. Optional Lightwell integration remains disabled pending authorized specifications, licensing and sandbox tests. |
| S3 · P1 VERIFY, P0 REPORT, ACCESS | **Partial.** Current order and receipt checks enforce signed lab claims. The complete suite matrix is proposed. Depends on S2, independent runner and assessor keys and versioned suite policies. | QA and independent assessor verify before/after, functional, integration, API, performance, security and recovery evidence. Tamper with tenant, artifact, manifest, case, time, signer and report. Missing, skipped, stale or failed required cases block review eligibility. Validate old v1 files without granting new assurance. |
| S4 · P1 VERIFY, P0 JOBS, DEPLOY, OPS | **Partial client.** Isolated managed executor, watchdog and release handoff remain open. Depends on S3, dedicated sandbox, separate change authority and administrator remediation lab. | Security and operations demonstrate denial of self-approval, expired orders, replay, production access and prohibited egress. Kill worker and lose replies. Verify fenced recovery or quarantine. Change manager verifies separate human rollout, rollback evidence, post-change assessment, closure and reopening. No automated production writes. |
| S5 · P0 UX, EXPORT, ACCESS and P2 assistant | **Proposed integration.** Current task UI, reports and read-only context packs remain. Depends on S1–S4. Optional inference also needs approved privacy terms and tenant authorization. | UX, security and privacy reviewers exercise all six steps at desktop, tablet and mobile widths with keyboard and screen reader. Reject cross-tenant citations, fabricated facts, malicious text and revoked access. Preserve deterministic outcomes with inference off. Show blocked steps and synthetic origin through export. |

### Future engineering gates

All rows below are **proposals, unimplemented as integrated services**. S0 acceptance is the first dependency. The [engineering contracts](governed-remediation.md#engineering-after-scanner-acceptance) preserve four separate authorities for read-only assistance, patch engineering, independent testing and deployment.

| Extension | Further dependency | Acceptance evidence and reviewer |
|---|---|---|
| S1 · defensive discovery, coordinated vulnerability disclosure and upstream contribution | Authorized review charter, restricted intake and legal contact | Security lead and counsel verify scope, embargo isolation, disclosure timeline and explicit upstream approval. |
| S2 · AI-assisted source-code patch generation, security backports and optional Lightwell or other authorized providers | S1, licensed sources, supported streams, separate sandbox | Maintainer rejects out-of-scope changes and untrusted providers. Security verifies no access to assistant credentials, test policy, merge or production. |
| S2–S3 · independently reviewed reproducible package builds, reusable signed remediation artifact catalog, remediation knowledge and compatibility evidence | Signed candidate, separate builders, S3 approval before publication | Release engineering compares two clean builds. Reject substitution, incompatible versions, replay and revoked entries. Reuse requires fresh assessment. |
| S3 · application-specific functional and security regression testing, infrastructure and AI workload validation | Independent suite owner, approved environments and hardware | QA binds both builds and suite versions, records compatibility and recovery, rejects missing cases, performance or inference regressions. |
| S3–S4 · vendor-neutral virtual patching and temporary mitigation | Approved enforcement point and removal plan | Operations demonstrates side-effect checks, expiry, rollback and continuing risk visibility. No false closure. |
| S4 · governed approval-based production deployment | Independent change control after assurance | Production owner witnesses scoped authorization, rollback and verification. Deny self-approval and stale artifacts. |
| Beyond S5 · future policy-driven automatic deployment | **Disabled, no authority or implementation.** Requires new independent authorization and separate release review | Independent security and change authority must verify fail-closed policy, revocation, stop and recovery. No current gate enables it. |

### Remediation corrections · PR #72

**Internally tested, awaiting human merge approval.** Baseline `b86c3244ebb4b83e21202c5f981289549ab7393e`. Correction commit `8b8bb7978a4dd82938b0b6f4766cdd9d85c1bf36` preserves urgent decisions and mitigation deadlines without rewriting SSVC, and stops missing binary links from generating new Go absence claims. See the [regressions and rollback implications](assessment-gap-analysis.md#first-implementation-change-for-review). Existing controls and proposal-only boundaries stay in force.

- Review correction `ca5e6c336437f5aa745d8d4aa1b01ffee19f2099` shares fast-lane policy across scoring and planning, evaluates overdue state per member and rejects ambiguous or conflicting exclusion evidence. Local lint and the same full and race suites below passed again. Feed pins passed and both Gosec passes checked 198 files with the existing 13 reviewed sites and zero unresolved findings. Vendor identity authentication remains an upstream trust requirement.
- Baseline package audit passed 133 top-level tests. At the correction commit, `make lint`, `go test -count=1 ./...` (56 packages with tests) and the Bash command below (16 packages) passed locally. Feed pin validation passed. Local Gosec 2.30.0 normal and forced-annotation passes checked 197 files, 13 exact reviewed sites and zero unresolved findings. Recheck pins, unmodified gates and fresh-clone rootless evaluation in CI before human merge.
- Reviewers should verify that an unfixed, urgent Track group retains mitigation and its earlier deadline, ordinary Track grouping still works, and unknown evidence cannot justify exclusion. No scanner acceptance, AI service, provider approval, model inference, external execution, rollout, benchmark or production qualification is claimed by this change.

```bash
go test -race -count=1 ./pkg/{brief,threat,reach,prioritize,ssvc,remediate,verify,autofix,vex,provenance,assistant,plan,urgent,report} ./internal/{console,evidencebatch}
```

PR #72 head `b86245d5d2bd7b3b31d3ad38aa014798d01009f2` passed hosted
[Validation](https://github.com/radmike78/scanner/actions/runs/49447578228)
and [Local evaluation](https://github.com/radmike78/scanner/actions/runs/49447578247).
PR #73 incorporates that head via `19c6808`. Review #72 first and retain
its ancestry. Recheck #73 against the actual merge base before approval.

All 17 [administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) remain open. They are podman, kubernetes, openshift, runtime, database, scanners, linux, windows, vmware, nutanix, kubevirt, ai, compliance, identity, remediation, disconnected and security. Existing CI, supply-chain, legal, independent penetration review and [deployment gates](deployment-release-gates.md) remain mandatory. Keep protected evidence private.

## Disposable Linux remediation

**Partial.** #74 merged at `0780e8e9b52987e8171b36efd863c721e1c0124b` after the [combined validation](https://github.com/radmike78/scanner/actions/runs/49467894958) and [rootless evaluation](https://github.com/radmike78/scanner/actions/runs/49467894925) passed at `95bc5511c4e7f9e36d0b8b56899c7f22cd3c0775`. The corrections in #74 preserve independent review and block preflight at maintenance start. The following exercise extends the existing S1–S4 work. It closes no production gates.

| Component | Evidence and status | Open gate |
|---|---|---|
| S0 workload coverage | **Partial.** User-selected inventory, signed evidence exchange and fixed synthetic four-engine run remain separate. The Debian and Python labs are separate profiles. | Approved current vendor feeds and genuine user-selected four-engine orchestration, per-engine coverage and resource records and independent vulnerable/fixed adjudication. No clean workload claim. |
| S1–S2 intelligence and campaigns | **Tested in scope** at `011520dd21db7f1854c499b1d5a7938b3e90555b`. Two published trust-root withdrawals, actual installed bundle checks, urgent campaign, stable scoped IDs, ownership and status projections and evidence drill-down. | Independent applicability review, organizational SLA enforcement, enterprise campaign coordination, approved alternatives, independently verified closure and recurrence beyond exact local matches. No inference of compromise or missing CVSS values. |
| S3–S4 package installation and assurance | **Hosted lab tested** at `6e1661048a2e05ac3f7e401bdfe0baaaf3bd5a30`. [Rootless Ansible job](https://github.com/radmike78/scanner/actions/runs/49469327158/job/152285441790) on Ubuntu 24.04 ran 2024.6.2 → 2026.11.20 → 2024.6.2 with independent Go criteria and a separate Python probe. Upgrade took 11.11 s. A second trial took 11.03 s and was correctly blocked by health and configuration checks. Both verified rollback. | Verify broad introduced-CVE coverage, independent off-worker measurement, production-like functionality, VM recovery, real operator credentials, independent image approval, outage behavior, service management and independent controls. The signed Debian simulation still needs its own image acceptance. |
| S4–S5 authority | **Restricted lab only.** Advisory default, per-image one-use Ed25519 permit for assisted mode, private result and no production action. Autonomous mode rejected. | Approved enterprise integrations, independent security assessment, recovery and deployment authority remain open. |

[Reproduction and dependencies](../deploy/automation/lab/README.md). The first hosted runs correctly blocked missing evidence. Ansible multiprocessing could not use read-only shared memory. The fix provides a private 8 MiB noexec mount with no host IPC and preserves rootless, offline, dropped-capability and read-only settings. Both callers of the bounded child launcher are pinned by the security gate. No new Gosec suppression. The local role test also caught an ambiguous YAML option and the test now uses a quoted binary-only argument.

`make lint`, `go test -count=1 -p 2 ./...`, `go test -race -count=1 -p 2 ./...` passed (57 packages with tests each). 30 tests passed under `python3 -B -m unittest discover -s scripts`. The advisory fixture lock parsed and passed its time checks. Gosec 2.30.0 checked 216 files, 13 reviewed sites, zero unresolved. Chromium passed both dashboard scenarios at 1440, 820 and 390 pixels using `scripts/rehearsal_browser.py` with private local observations. The local role used the same pinned certifi releases and probe in a temporary Python environment. Its reports are unauthenticated replays. Hosted rootless test signatures are test-only. Keep private artifacts off public CI. The [17 external gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) remain mandatory.

### S1–S2 · Saved campaign review

**Local evaluation tested, enterprise acceptance open.** At `9f79ec8ed39ea65303ff3f6be3619718e895b845`, My assessments → Remediation reads the local tenant's PostgreSQL assessments and replays their review logs. It shows task ownership, deadline and exception expiry, test approval and reviewed closure. Human closure is an attestation. The list is a read-only overview refreshed on demand, bounded to 4,096 tasks and 8 MiB. Each decision still checks the original job, digest, subject, role and ledger revision. An invalid source or ledger blocks the combined view.

An explicit affected observation captured after closure reopens review in the overview only when the workload identity, installed version, origin, software scope, action and declared engine set match and coverage is complete and undisputed. The new case starts without transferred authorizations. Timestamps and dispositions from imported snapshots remain claims. Cases stay separate across upgrades, changed corrective actions and missing scope. Absence never proves remediation. Keep independently verified recurrence, production policy and all 17 external gates open.

- `go test -run Campaign ./internal/console ./cmd/krino-local` passed, including foreign tenant, corrupt source, forged closure, stale exception, cancellation, scope mismatch, coverage gaps and resource limits. `make lint`, `go test -count=1 -p 2 ./...` and `go test -race -count=1 -p 2 ./...` passed with 57 tested packages per suite. Gosec 2.30.0 checked 218 files and 13 reviewed sites with zero unresolved. The advisory fixture lock was current at test time. `python3 -B -m unittest discover -s scripts` passed 30 tests.
- Chromium and PostgreSQL 17.12 passed the local loopback run of `scripts/evaluation_browser.py` with separate analyst and reviewer sessions at 1440 px and dashboard checks at 1440, 1100, 820 and 390 px. Three widths exercised the recurrence screen. Ten saved jobs were checked with the readback from `scripts/test_evaluation.sh`. The host test redirected service paths and port only. It used synthetic review data. A stale test binary, a dashboard identifier collision and hidden cards interfering with history were corrected before the successful run.
- On a disposable Linux runner with rootless Podman and Chromium, set `BROWSER_PYTHON` to the interpreter with the pinned browser dependencies and run `scripts/test_evaluation.sh` from a clean checkout. Require the original five decisions and single unassigned recurrence across restarts, then an empty overview after reset. This is separate from scanner accuracy and live remediation acceptance.

### S3 · Reproducible historical lab results

**Corrected** in `b9d0020b098166b10772e6a71b3efc9b2e84974b`. Comparing the same lab input twice exposed both report-time renewal of the historical advisory timestamps and nondeterministic snapshot encoding. The [replay instructions](../deploy/automation/lab/README.md) explain the pinned review day, unknown execution time and observation digest. The normal and deliberately unhealthy saved runs each produced matching bytes on two independent CLI invocations per format (before, after, recovery, JSON and dashboard). The unhealthy replay returned exit 1 each time. Chromium passed both dashboards at 1440, 820 and 390 px. `go test -count=12 -run TestLab ./internal/automation` passed. This comparison checks reproducibility only. It grants no execution authority or fresh feed coverage.

### S0, S2 and S3–S4 · Package and evidence trials

[Private operator instructions](../deploy/automation/package-trials.md) · Review alongside the 17 unchanged external gates.

| Requirement | Implementation and internal evidence | Open acceptance |
|---|---|---|
| S0 and S3 · Four-engine change evidence | **Partial.** `e5d07a1812e03b6aef24f238c56d896b95f9d3ac` adds an offline assessor that authenticates both exchanges and rederives them from the original reports, per-engine package lists, configuration and database pins. It signs scoped comparisons and blocks mismatches. `go test ./cmd/krino -run TestIndependentImageChange` passed using synthetic inputs, distinct Ed25519 keys, adverse package drift, new findings, changed feed and signature failures. | Scanner owner must still demonstrate authorized workload execution, independently sourced current feeds, per-engine provenance, measured concurrent resource use and independently adjudicated accuracy. The command has no live scanner or artifact deployment authority. |
| S2 and S4 · Signed host campaigns | **Partial.** `62c14a6f8bacfea03d1935e2c3670bbd55073c99` binds disposable package tests to approved campaigns, advisory references, scoped software stream, package versions, catalog, maintenance, recovery and one-use approval. `go test ./internal/automation -run TestPackageAuthorization` passed. On Debian 13, `python3 -IB deploy/automation/test_package.py` passed a real isolated Ansible transaction using inert data packages 1.0 → 1.1 → 1.0, installed file checks, six negative cases and unchanged host package status. Legacy simulation and Builder staging passed. | Platform owner must validate Ubuntu and EL9. DNF resolution has only policy-level tests. RPM installation, guest orchestration, service restart, reboot and broader dependency handling remain open. A separate administrator must verify upstream package signatures, licenses and supportability. |
| S3 · Independent assurance | Separate account and key supported for offline comparisons. The Linux CLI emits signed evidence with no production authority. | Separate live observer, authenticated scan-to-build linkage, recovery testing on a disposable VM and independent verification of application, configuration, performance and post-change security are outstanding. This work does not authorize closure, approval or deployment. |

Local combined validation on 2026-12-15 passed `make lint`, `go test -count=1 -p 2 ./...`, `go test -race -count=1 -p 2 ./...` (57 tested packages each), 30 Python tests, the advisory fixture freshness check and the two Gosec v2.30.0 passes (221 files, 13 previously reviewed sites, zero unresolved). An initial package run failed with incomplete tool search paths. The reviewed role now supplies the standard system paths. The local worker required IPC for Ansible RPC. No local Podman or KVM acceptance is claimed.

The [first hosted package run](https://github.com/radmike78/scanner/actions/runs/49565047900/job/152614843723) failed before installation. The runner and controller now agree on `catalog_sha256` and the pinned Bookworm test layer uses a separate Debian 12 software stream. An independent CLI replay also exposed a UTC offset comparison defect. Equivalent database instants now compare consistently without modifying signed bytes. The regression tests reject even a one-nanosecond change in validity.

## Assessment intelligence and lab preflight

**Historical pre-merge record.** Code at `9132164896f97bd3da2b2152d6135e944c8fb5fe` includes #73 at `097af8b62830d3629a1607fd8ab88cb8b0179d22` and #72 at `b86245d5d2bd7b3b31d3ad38aa014798d01009f2`. Preserve ancestry and repeat validation against main after each human merge. No release approval. All [17 administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates) stay open.

| Scope and owner | Evidence available | Remaining work and acceptance |
|---|---|---|
| S0 · scanner and lab administrators | [#73 validation](https://github.com/radmike78/scanner/actions/runs/49461746943) and [rootless evaluation](https://github.com/radmike78/scanner/actions/runs/49461746954) passed. The inert pair had four-engine overlap of 41,493 and 12,449 ns. Each engine reported one observation then zero. Offline dual-authority attestation covers supplied reports. | First priority remains selected-image acquisition and real concurrent Krino, Trivy, Grype and Clair execution. Require approved current vendor databases, distinct inventories, live worker evidence, resource traces including Clair and PostgreSQL, isolated registry, vulnerable and remediated controls and independent adjudication. Private Worker isolation and Offline advisory regression were skipped. No accuracy claim. |
| S1 · application security and risk owners | [Observation-level evidence](governed-remediation.md#current-review-and-lab-boundary), deterministic executive, administrator and engineer views, signed snapshot assistant export, incident escalation and conflict handling. | Validate vendor applicability, external control effectiveness, function use, downstream impact and evidence age independently. No automated proof of compromise or model inference. Finish rule pack and applicability validation before enabling changes. |
| S1–S2 · change owner | Campaign review waves, exact shared changes, owner and window constraints, conflicts, change risk and existing decision history. Suspected incidents hold routine review. | Reconcile live scheduling, redundancy, recurrent findings, exception state and competing changes across snapshots. Require vendor confirmation of support and independent closure evidence. No executable campaign or automatic scheduling. |
| S3–S4 · independent lab and automation administrators | [Local preflight](../deploy/automation/README.md) has a typed provider boundary, independent signed permit, bounded child, one-use reservation and receipt. Read-only Debian role and context generation tested separately. | Verify approved EE provenance, Podman isolation and resource enforcement on the intended host. Test interruption, recovery and independent audit retention. Package application, service health, restart, privileged credentials, rollback on a guest, controller and GitOps adapters remain unimplemented. Require a separate disposable VM, signed candidate, authorized change, before and after assessments, functionality and recovery evidence. No production or AI-generated execution. |

### Internal evidence for 9132164

- Go 1.27.5. `make lint`, `go test -count=1 -p 2 ./...` and `go test -race -count=1 -p 2 ./...` passed for 57 packages with tests. `python3 -B -m unittest discover -s scripts` passed 30 tests. The pinned advisory fixture lock passed its time and integrity checks. This does not establish real vendor feed freshness.
- Normal and forced-annotation Gosec 2.30.0 with `scripts/gosec_gate.py` passed for 213 files, 13 exact reviewed sites and zero unresolved alerts. [G204 review](gosec-review.md#lab-preflight-call-site) records replacement of the direct subprocess invocation. New tests check signed grant and evidence substitution, authorization expiry, wrong targets, output limits, eight simultaneous reservations, cancellation, failed health status and incomplete results.
- The Chromium evaluation script ran against isolated PostgreSQL 17 and loopback services with temporary path and address overrides. Widths 1440, 1100, 820 and 390, perspectives, campaigns, analyst/reviewer operations and persisted review readback passed. This host run used no container runtime.
- `python3 -IB deploy/automation/test_runner.py` passed with Runner 2.4.3 and Core 2.21.7 as a non-root account on Debian. Five unchanged tasks simulated the installed base-files version. Wrong installed version, downgrade, nonexistent candidate, absent package and malformed input were rejected. `python3 -IB deploy/automation/test_context.py` passed with Builder 3.2.0, including byte-identical staging and invalid reference checks. No approved base or Podman was available locally. The role operated on the disposable local environment. No VM or live change was attempted.

### Receipt regression at 4b18aa22380a3de0c80a2ce49edbbd250564daf0

A compiled CLI smoke test using a temporary signed host assessment and separate approver found a discrepancy between the empty checks list on disk and a null list on stdout. Both now use the same encoder. The private rerun verified campaign selection, a bounded assistant export without the private reference, a failed receipt when Podman was absent, identical stored and emitted data, and rejection of the consumed permit. `go test -race ./cmd/krino ./internal/automation -run 'Preflight|TestRejectBeforeDispatch|TestRacingReservations'`, `make lint` and the two-pass Gosec gate passed. This exercised the missing-runtime path only.

### Permit and grouping correction

Merged #72 at `a3b59b77e7b2b161c3e581260a2d995c4148457b` and #73 at `746dfd51869f94f8c8bdb54726c5b0424790f52d`. The #74 correction requires a preflight permit to expire strictly before maintenance starts, including a rejection at equality. Per-observation package_scope binds ecosystem, distribution, platform and software stream. Missing or conflicting scope prevents cross-workload campaign grouping and blocks preflight. Previously stored observations remain readable. The per-application proposal totals are descriptive only. TestCampaignScopeIsolation, TestCoordination, TestCampaignPlanning, TestPreflightReceipt, TestRejectBeforeDispatch, TestRacingReservations and TestAttestImages passed locally. Independent attestation of vendor support is still required.

## Concurrent engine evaluation · PR #71

**P0 ENGINE · partial.** [Run the comparison](clair-evaluation.md#parallel-image-comparison).
The optional Linux amd64 command runs the actual engines against two locked
OCI archives containing only inert Python package metadata. Trivy 0.77.0,
Grype 0.122.1, Clair 4.9.0 with PostgreSQL 17 and native Krino share one
fictional advisory. No production feed or real target was used.

- 2026-12-15 · At `096402990d3a9eb4792c0b0ba28cff1351cfe167`,
  [rootless Podman](https://github.com/radmike78/scanner/actions/runs/49437899871/job/152179507172)
  passed `./quickstart.sh compare --output "$RUNNER_TEMP/synthetic.json"`.
  All four engines reported one observation on 1.0.0 and zero on 1.0.1.
  Three-way process/request overlap was 100,770 and 61,558 microseconds
  respectively. The separate rootless browser and Clair service jobs passed.
  These intervals establish overlap only. Grype's empty report identifies
  the patched image but does not enumerate nonmatching packages.
- Earlier attempts exposed an unsupported offline import range, absent
  RHEL mappings and an empty npm index. The fixture now uses the default
  Python scanner and supported clairctl import. Only the disposable
  non-RHEL lab uses empty local RHEL maps. The static gate preloads the
  separate build module before its offline analysis.
- At `5928a7ea82cd1706fd37df183638f95f8da95fc7`, a local test with
  executable and fixture paths relocated through a Go overlay ran all
  four engines with a fresh matcher and index. Overlap was 115,679 and
  43,882 microseconds. Authenticated Chromium import returned HTTP 202,
  then the stored report showed all four engines on KRINO-LAB-0001.
  A false proposal conflict between 1.0.1 and >= 1.0.1 was corrected
  for the fixed test advisory. The original fix expressions are retained.
- Local regression at the corrected revision passed `make lint`,
  `go test -count=1 ./...` (56 packages with tests), `go test -race -count=1
  ./cmd/krino-compare ./cmd/krino-eval ./internal/evidencebatch ./pkg/report`,
  `python3 -B -m unittest discover -s scripts` (26 tests), feed pin validation
  and Gosec 2.30.0 (197 files, 13 reviewed sites, zero unresolved).
- **Open** · The dashboard imports the comparison snapshot. Customer
  workloads, remote Clair or Quay image execution, verified live advisory
  refresh, independent detection accuracy, performance and resource
  acceptance and the 17 administrator gates remain separate requirements.

## Clair and Quay service connections · PR #70

**P0 ENGINE · partial.** [Operator guide](clair-evaluation.md). On top of
`7354a4350adf3bbcb2c4154c4b03d58529978ae6`, commits `4f2249c`, `cef1649`
and `a4ab809` implement the isolated optional Clair 4.9.0 and PostgreSQL
17 pair and named read-only service connections. No production scanner
endpoint, feed refresh, registry access or workload execution was added.

- 2026-12-14 · Linux rootless Podman [job 152113662554](https://github.com/radmike78/scanner/actions/runs/49418868176/job/152113662554)
  passed `bash scripts/test_clair_service.sh`. The earlier API check failed
  on a quoted signing key. The corrected run checked database migrations,
  an authenticated index state, health and readiness, a non-superuser
  role, no published ports, restart persistence and removal. The local
  Docker attempt exhausted temporary storage and supplied no acceptance
  evidence.
- `make lint`, `go test -count=1 ./...` (55 packages with tests),
  `go test -race ./cmd/krino-eval ./pkg/report` and the two-pass Gosec
  v2.30.0 gate passed locally with zero unresolved alerts.
  `python3 -B -m unittest discover -s scripts` passed 26 tests including
  loopback HTTPS profiles, TLS rejection, token permissions, redirect,
  size and malformed response cases. See the PR checks for final browser
  and revision evidence.
- External Clair gateways and Red Hat Quay installations still require
  authorized HTTPS validation. Quay registry health does not prove Clair
  health. Index state does not prove feed freshness or detection. Live
  findings, image handoff, registry permissions and the four-engine
  benchmark are outstanding under **scanners**. All 17 gates remain open.

## S0 image integrity and private benchmark

**Partial · P0 ENGINE, JOBS, UX, BENCH.** [Evaluation and private lab procedure](s0-acceptance.md).
**Offline producer · `83e21238f93df2e6ba2e4a4b6712fde394c0ce54`.**
[Linux attestation](s0-acceptance.md#produce-an-approved-image-snapshot)
checks independent review, settings and database bytes, policy validity
and the package mapping from each engine before signing.
`go test -race ./cmd/krino ./pkg/report -run 'Test(AttestImages|ImageOriginalsCLI|ImagePolicy|SignImageCoverage|FourSourceResults|PinnedImage)'`
passed, including the inert four-format CLI round trip and rejection of
self-review, bad counts, inventory substitution, expiry and database changes.
Approved inputs remain external. This path does not establish live execution.

**Linux offline implementation tested locally · `ae39b10d66925f76790cee6e3eeca2eddf69324a`.**
PR #73 adds [direct pinned OCI directory inventory](s0-acceptance.md#inventory-a-linux-oci-directory)
and [encrypted capture, replay and single-object recovery](s0-acceptance.md#retain-and-recheck-original-evidence)
for independently signed v2 inputs. The local operator supplies the authorized
tenant, original objects and key. The service does not provision these.
A verified package inventory cannot establish any engine's CVE coverage.

- The compiled `krino inventory-oci --layout` smoke test on a local inert
  multi-descriptor index accepted pinned ARM64, rejected AMD64, returned
  one package, created a 0600 file and refused replacement. Directory tests
  rejected ambiguous pins, altered bytes and symlinks. `TestImageOriginalsCLI`
  exercised multi-chunk reports, replay without originals, recovery, wrong
  scope, changed policy, tampering, truncation, trailing bytes and permissions.
- `make lint`, `go test -count=1 -p 2 ./...` and `go test -race -count=1 -p 2 ./...`
  passed with 56 tested packages per suite. `python3 -B -m unittest discover -s scripts`
  passed 30 tests. Feed lock validation passed. Corrected five unchecked
  archive cleanup errors. Both Gosec 2.30.0 passes then checked 204 files
  with 13 existing reviewed sites, zero unresolved findings and no new exclusions.
- This tests local storage and inventory only. Independent cryptographic
  review, managed tenant credentials, worker publication, long-term archival
  recovery beyond the original policy validity and external acceptance remain open.

**Combined review · `80928970d6e895313055739f388a99162a7bd328`.**
The local service now inventories a selected, pinned single-platform Linux
OCI archive without executing the image. This is separate from the browser
posture projection. The guided flow stores reduced package coordinates and
exposes inventory gaps and all four unavailable CVE checks. Image tasks
require validation and a feed window on production and replay, and support
per-producer progress and cancellation. The offline coverage v2 signer checks
private report and inventory bytes against the declared hashes before
signing under an independently provisioned policy. The scorer requires
private digest-addressed artifacts. Neither verifier adjudicates content.

- Combined local `make lint`, `go test -count=1 ./...` and
  `go test -race -count=1 -p 2 ./...` passed (56 packages with tests each).
  `python3 -B -m unittest discover -s scripts` passed 30 tests. Feed pins
  validated. Gosec 2.30.0 rejected a changing checkout (199 versus 200 files).
  Both passes on the frozen commit covered 200 files with 13 exact reviewed
  sites and zero unresolved findings. No gate or exclusion changed.
- Authenticated Chromium
  on disposable PostgreSQL 17 exercised analyst and reviewer flows at
  390, 820, 1100 and 1440 pixels using relocated local service paths.
  The ARM64 fixture rejected an AMD64 selection, returned two package
  coordinates with four gaps and passed persistence readback. Hosted
  rootless and security checks are recorded on the exact PR revision.
- [Hosted inert comparison at 85df0cd](https://github.com/radmike78/scanner/actions/runs/49454727486/job/152236746977)
  recorded one observation per engine then zero, with common intervals of
  52,077 and 12,773 ns. Runner and child CPU deltas were 1.245441 and
  1.227937 seconds excluding Clair and PostgreSQL. These timings establish
  fixture overlap only. No accuracy or throughput extrapolation.
- Follow-up `bfa614f8f708bfd6eb1b5cb9a25bee72a2f6999c` evicts stale
  evidence on replay and at batch completion even if a faster engine had
  already finished. `go test -race ./internal/evidencebatch -count=3`
  passed, including expiry of a cache hit during another producer's work.
  Check the final hosted runs on PR #73 before merging.
- **Earlier branch evidence** follows for traceability.

2026-12-15 · Implementation `0cc252a5230b2a89cfa7343bbacc08110f05b8ff` on
`b86c3244ebb4b83e21202c5f981289549ab7393e` adds local OCI browser
verification and posture assessment, four explicit unavailable CVE engines,
reference inventory and configuration digest binding, fresh and cached
body validation hooks, typed gaps, measured fixture timing and process
usage, and private paired-trial scoring. The reference inventory digest
does not establish independent engine inventories.

- Local `make lint`, `go test -count=1 ./...` (56 packages with tests),
  targeted race tests (19 packages), `python3 -B -m unittest discover -s scripts`
  (29 tests), feed pin validation and both Gosec 2.30.0 passes (197 files,
  13 reviewed sites, zero unresolved) passed. Authenticated Chromium at
  390, 820, 1100 and 1440 pixels and analyst/reviewer flows passed with
  disposable PostgreSQL 17, loopback and relocated filesystem paths.
  Tested digest rejection, submitted projection, four gaps and review
  persistence. Hosted rootless results belong to the exact PR check runs.
- Follow-up on the same branch adds opt-in authenticated four-engine
  coverage with pinned per-engine inventory, package count, settings,
  platform and database validity. V1 remains readable. The first hosted
  [fixture check](https://github.com/radmike78/scanner/actions/runs/49449006596/job/152217473404)
  found **zero** four-way overlap despite 129,674 and 87,502 µs external
  overlap. Native matching now starts on actual Clair request dispatch.
  The [retest at da0132f](https://github.com/radmike78/scanner/actions/runs/49449521021/job/152219200815)
  measured 63,418 and 11,201 ns four-way overlap on the inert pair, with
  runner and child CPU deltas 1.157771 and 1.129975 s excluding services. The separate Chromium
  directory-selection test timed out twice on the hosted runner. Replaced
  the browser-specific directory picker with standard file selectors.
  Retest with a wrong pin, a same-size substituted layer and an intact image.
  See the final review SHA checks. No waiver.
- **Open implementation** · Authorized workload orchestration, independent
  inventories including empty-result validation, actual database identity,
  connecting the signer to authenticated live producers, enforced live freshness,
  full-service telemetry, managed retention of live reports, registry authorization
  and live scanner progress in the wizard. The
  offline scorer requires external measurements and independently trusted
  pins. No customer workload, production feed, detection or speed claim.
- **Open acceptance** · Private authorized operator, independently adjudicated
  corpus, interruption records, full resource traces and signed reviewer
  decisions required. Preserve all 17 administrator gates and the release hold.

## Guided evaluation after PR #67

**P0 · implemented and internally tested for the local profile.** Baseline
`a034342a6782644f425896242aa25eca48a2a463` and implementation
`7240da29efcfae465d92bab3aece094733157b6b`. The [evaluation guide](evaluation.md)
covers the four focused scopes, comprehensive assessment, prerequisites,
progress and cancellation, coverage-first results, shared corrective actions
and integration catalog. Scope selection applies to supported evidence only.
Missing capabilities stay visible. Approval and execution boundaries remain
in place. The sample portfolio does not represent live infrastructure.

- 2026-12-14 · `make lint`, `go test -count=1 ./...` and
  `go test -race -count=1 ./cmd/krino ./cmd/krino-local ./cmd/krino-eval ./internal/console ./pkg/report`
  passed. `python3 -B -m unittest discover -s scripts` passed 24 tests.
  Gosec v2.30.0 normal and raw scans with `scripts/gosec_gate.py` passed
  with 13 reviewed findings and zero unresolved. Feed lock freshness passed
  at test time. Both changed scripts passed `node --check`.
- Local Chromium with PostgreSQL 17.12 and the evaluation worker passed
  `scripts/evaluation_browser.py` using temporary service paths and port.
  The run exercised login and role boundaries, keyboard navigation, both
  themes, filters, evidence and exports, cancellation, worker measurement,
  scoped configuration and XCCDF import. Eight jobs were read back.
  [Desktop](images/evaluation-home.png), [tablet](images/evaluation-home-820.png)
  and [mobile](images/evaluation-home-390.png) are browser viewport captures.
  This run caught mobile header clipping, stale progress text and a navigation
  error. All three were corrected before the passing run.
- See the linked PR's **Local evaluation** and **Validation** checks for
  fresh-clone rootless Podman and CI evidence. No local Podman runtime was
  available. Physical device and independent accessibility review, macOS
  and Windows Podman Machine testing, concurrent live Trivy, Clair, Grype
  and Krino workload acceptance and all 17 production gates remain open.

## Core assessment requirement · configuration, practices and readiness

### Best-practice expansion after PR #66

**P0 · implemented in part, internally tested.** Baseline
`c631fd6cf56b460def87694d3d36bfd74528ece4`. Implementation
`a7dbe45620ccfc9d792ef240abfdf64361be96bc`. This entry supersedes the
initial counts and source gaps below for the named checks only.
[Profile, source and replay procedures](practice-assessment.md#configuration-projections).

| Scope | Evidence | Remaining acceptance |
|---|---|---|
| 66 built-ins, 26 added | `krino report --format catalog` SHA-256 `919efc51b5f687289b5c18c33237ca4ac0b9d332260d104d4e2ea10a78ddd79a`. Archived v1.0 SHA-256 `92009df6d0f5cf68f169082e7456a505e6fedb2162cde5c045be8a3bfe5fe96a`. Review by 2027-03-14 UTC. | Platform owners must independently review boundary cases and sign expected results per release and architecture. Legal must review licenses and entitled matrices before redistribution. |
| Vendor and operational guidance | Broadcom HA, Tools, lockdown and backup API references. Nutanix RF3, HA, Prism recovery and NKP maintenance. Container, pod, OpenShift, Linux, AD, database, GPU, cloud, storage and CI/CD scope detailed in linked guide. | Partial coverage only. Product release matrices, platform-specific lifecycle exceptions, advanced interoperability, automatic inventory outside documented collectors and live vendor validation remain open. |
| Assessment and lifecycle | Local procfs measurements, sanitized vSphere and OCI projections, Pod declarations, technology profiles, signed confirmations and snapshot exceptions, draft downloads, digest-bound replay, comparison and priority grouping. | Signing and approval stay offline. No browser trust enrollment. Independent confirmation content, operator identity and actual closure require separate verification. |
| Synthetic evaluation | `krino report --snapshot deploy/evaluation/sample.json` produced 134 practice records across 33 workloads, 8 fails, 35 warnings, 44 passes, 39 insufficient, 5 manual, 3 inapplicable, 31 action groups and 42 separate vulnerability instances. One asset lacks an applicable pack. | No live vendor or scanner claims. Windows and macOS Podman Machine, Fedora and enterprise Linux acceptance remain open. Preserve all 17 external gates and concurrent Trivy, Clair, Grype and native workload acceptance. |

Local passes on 2026-12-14 UTC include `make lint`, `go test -count=1 ./...`
(55 packages with tests), `go test -race -count=1 ./cmd/krino ./cmd/krino-local ./cmd/krino-eval ./internal/console ./pkg/report`,
`python3 -B -m unittest discover -s scripts` (24), feed lock validation and
Gosec v2.30.0 normal and suppression-disabled checks via
`scripts/gosec_gate.py` (193 files, 13 reviewed sites, zero unresolved).
PostgreSQL 17.12 with local socket path overrides and authenticated Chromium
at 1440 and 390 pixels passed the evaluation browser exercises and seven-job
readback. The clean-clone rootless run is tracked separately by the PR's
Local evaluation workflow. Initial workbook, catalog totals and version
fixtures were corrected for added records and the exact OpenShift minor.
Independent review remains mandatory even where automated tests pass.

### Original PR #66 evidence

**P0 · implemented in part and internally tested.** Implementation
`d4098e8abc43aa923338e3b0cf6e1648edf544d2` and evaluation integration
`2fb6ddb202125a81cf1b854647642ba55e759704` build on PR #65. See the
[practice workflow and coverage boundaries](practice-assessment.md).

| Requirement | Implementation evidence and remaining work |
|---|---|
| Categories and inventory | Existing vulnerability evidence plus 40 versioned predicates across nine additional categories, with imported control records. No scanner quorum or CVSS for non-CVE checks. The 25-workload synthetic portfolio yielded 69 practice results, six fails, 23 warnings, 19 grouped actions and 42 separate vulnerability instances. One workload lacks an applicable pack. |
| Technology coverage | Initial checks cover containers, Kubernetes, OpenShift, virtualization, guest OS, AD, databases, cloud, networking, storage, GPU, inference and CI/CD. Complete product-specific, version-specific and architecture coverage remains open, including Broadcom guidance, entitled Nutanix matrices, vendor backports, GPU compatibility, cloud and directory integrations. Human platform owners must validate actual exports and lifecycle boundaries. |
| Sources and execution | Public source links, retrieval hashes, original predicates, bounded parallel execution, profiles, signed CLI organization packs and scoped exceptions. Existing OpenSCAP result and approved XCCDF support retained. OPA and Trivy configuration execution and further CIS, DISA, CISA, NSA, MITRE and vendor content require review, integration and authorized validation. No restricted content shipped. Independent benchmark oracle, license counsel and publisher authenticity review remain open. |
| Reporting and remediation | Separate status and priority, owner and scope filters, shared recommendations, conflicts, comparison, CSV, Excel, HTML, JSON, SARIF and browser PDF. Preserve original snapshot and exported report together. Durable historical catalog replay, richer exception management in the GUI and independently verified practice closure remain open. No infrastructure changes authorized. |
| Acceptance | Local tests below exercise code behavior. Independent expected outcomes, live workload evidence, authorized four-engine performance and all 17 production gates remain open. |

Passed `make lint`, `go test -count=1 ./...` (55 packages with tests),
`go test -race -count=1 ./cmd/krino ./cmd/krino-local ./cmd/krino-eval ./internal/console ./pkg/report`,
`python3 -B -m unittest discover -s scripts` (24), and Gosec v2.30.0
normal and suppression-disabled output via `scripts/gosec_gate.py` (192
files, 13 reviewed sites, zero unresolved). Feed lock validation passed
on 2026-12-14 UTC. PostgreSQL 17.12 and authenticated Chromium desktop
and mobile checks passed with disposable local paths. Corrected mobile
layout overflow and retained the previous workbook rows alongside new
practice records. See the linked PR runs for fresh-clone Podman lifecycle
and full automated gate evidence.

The first PR #66 platform build rejected five extra linked modules
introduced by the Kubernetes quantity parser. The declaration check now
uses a bounded standard-library predicate. Zero, missing, malformed and
unrecognized quantities have regression coverage. The image license gate
is unchanged. CLI checks with a disposable Ed25519 key verified the rule and
exception in six formats and rejected a modified document before output.

## Evaluation phase 2

**Implemented and tested locally** at `bb29445069d7d618c1f5c89821c5d31c5e64f418`
from PR #64. See [native assessment](evaluation.md#native-assessment).
The demo now has 21 workloads, ten applications, 42 findings and 11
disagreements. These are synthetic. The worker measures its own process
and can separately evaluate entered Kubernetes and OpenShift settings.
Neither supplies vulnerability coverage. The 17 production gates and
concurrent Trivy, Clair, Grype and native workload testing remain open.

- Passed `make lint`, `go test -count=1 ./...` (55 packages with tests),
  `go test -race -count=1 ./cmd/krino-local ./cmd/krino-eval ./internal/console ./pkg/report`,
  and `python3 -B -m unittest discover -s scripts` (24 tests).
- Gosec v2.30.0 normal and suppression-disabled output checked with
  `scripts/gosec_gate.py` covered 188 files, 13 exact reviewed sites and zero
  unresolved alerts. The advisory lock passed its freshness check on
  2026-12-14 UTC. Recheck at use time.
- Chromium at desktop and mobile widths with PostgreSQL 17.12 and local
  binaries using temporary paths and a loopback listener passed two-role
  access, sampling cancellation, worker check, entered OpenShift assessment,
  imports, report export, history, decision readback and system health.
  The hosted `scripts/test_evaluation.sh` workflow separately checks a fresh
  rootless deployment, restart, failure recovery, reset and uninstall.
  See the linked PR checks for the result on the exact revision.
- **External validation pending** for macOS and Windows VM launchers,
  Fedora and enterprise Linux. Launcher boundary tests cover command
  constraints, machine identity and listener checks only.

## Local assessment workspace · PR #64

**Evaluation only.** The live four-engine workload and 17 administrator
gates remain open. See [My assessments](evaluation.md#try-your-own-evidence)
for formats, sample inputs and retention limits. Do not submit sensitive data.

| Requirement | Implementation and evidence | Outstanding boundary |
|---|---|---|
| JOBS, DATA, DEPLOY | `3b7894bc636e47ff452ae4ca23b116931972eece` passed [rootless Podman on a clean clone](https://github.com/radmike78/scanner/actions/runs/49321901560/job/151767207760). The separate local tenant processes supplied files and preserves review history. The browser has no database socket. | Single-user evaluation. Site recovery, sustained load and production isolation still need acceptance. |
| REPORT, ACCESS, API | `263331bb1f5f2b4b5aba0775eb55b7e6368196da` passed local Chromium with PostgreSQL 17.12 using temporary socket paths and loopback. Two profiles requested and approved testing, read back both events, rejected a role override and compared same-scope captures. The walkthrough also checked a partial Linux inventory, export integrity, rejected format mismatch and desktop and narrow layouts. | Both keys are available to the local operator. Decisions are attestations only. No rollout, independent closure, external identity or live scanner acceptance. |
| CI, INPUT | On the same source, `go test -count=1 ./...` passed in 55 packages. `go test -race ./cmd/krino-local ./cmd/krino-eval ./internal/console ./pkg/report`, `make lint` and 21 Python tests passed. The two-pass Gosec v2.30.0 gate checked 186 files, 13 previously reviewed sites and zero unresolved alerts. An initial URL construction finding was resolved by separating the request path from the fixed Unix transport and removing redirect handling. | No additional suppressions. Independent security review and authenticated production testing remain required. |
| INFRA, AI, COMPLIANCE | Input tests process bounded Linux, Windows, pod, VMware, AI and XCCDF records. Standalone projections explicitly report missing vulnerability coverage. | File evidence only. No live collection, approved benchmark execution, certification or feed authentication inferred. |

The [PR and final checks](https://github.com/radmike78/scanner/pull/64)
track the deployed source. The extended `scripts/test_evaluation.sh` checks
review persistence after stop and database interruption, and an empty
workspace after reset.

## Local Podman evaluation · PR #63

Evaluation only. The 17 production acceptance gates remain open. Base
`b63838f19b19755ed473c621480c7f1a41fc56f4` includes PRs #1–62. The new
profile is separate from the private evaluation bundle and production services.

| Requirement | Tested evidence | Boundary |
|---|---|---|
| Rootless lifecycle and PostgreSQL worker | [Hosted run](https://github.com/radmike78/scanner/actions/runs/49313421582) on `831f592a70781163b02f6f51016145a303820887` passed on Ubuntu 24.04 with Podman 4.9.3. First attempt rejected tmpfs ownership options. The server now creates its own private key directory. | Synthetic snapshot only. No scanner, feed freshness or production platform acceptance credit. |
| Authenticated dashboard and exports | `ad4a34ce1d20f7439862a47a35126a50ea877a7b` includes the same-origin form correction. Local Chromium at 1440 and 390 pixels passed all eight tasks, tour, GPU detail, rehearsal, seven downloads and PDF generation against a loopback build with temporary paths and PostgreSQL 17. README captures are from that build. | Local browser check used a host build. The [evaluation workflow](../.github/workflows/evaluation.yml) separately checks Chrome against the Podman deployment on a clean clone. |
| Security and regression | `make lint`, `go test -race ./cmd/krino-eval ./internal/console` and the Gosec 2.30.0 two-pass check passed locally. 181 files, 13 existing reviewed sites, zero unresolved alerts. | Independent review, live multi-engine accuracy and performance remain outstanding. No macOS or Windows Podman Machine validation. |

See [operations and reproduction steps](evaluation.md). The merge commit and
its hosted checks are linked from [PR #63](https://github.com/radmike78/scanner/pull/63).

## Evaluation freeze · DEPLOY, SUPPLY, ASSURE · 14 December 2026

The reviewed source baseline `470da9f1d832a80701b678fc66e91e58cc064973`
merged PR #61 after PRs #59 and #60. Main Validation 49237057445,
Worker isolation 49237057119 and Offline advisory regression 49237057169
passed. Conditional rootless Podman and pin proposal jobs were skipped.
The latter regression used bounded inert OCI inputs with Trivy, Grype and
native matching. Clair was unavailable. All 17 external decisions remain
open in the [administrator handoff](administrator-acceptance.md).

**Correction at `7dcdb84679b1a8fdcf24c2818cdde768ff911476`** · The
capture checker accepted positive but changed budgets, altered probe
timing and a different staging UID. Replayed each platform's job and
stream templates from `scripts/render_platform.sh` with simulated status.
The four intended profiles passed. All 16 altered combinations (worker
memory, staging CPU, readiness failure threshold or staging UID) now fail.
`python3 -B -m unittest discover -s scripts` passed 21 tests including
`test_cluster`. This is offline regression evidence for misconfiguration
controls. The cluster security reviewers still own admitted pod, actual
runtime enforcement, disruption and credential isolation checks. Use the
private candidate receipt for exact final merge and CI identifiers.

## Internal completion review · 14 December 2026

The last column starts with the matching [administrator gates](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates).
It separates the next engineering or site task from the original acceptance
scope. A requirement in that scope remains open until the full result is
demonstrated. Previous dated results and feed expirations are historical.
Use the exact candidate's verification receipt for its builds, test runs,
feed pins, CI run IDs, merge hashes and evidence limits. No external gate
has been signed off.

At `1e7d0ee00cb494fab2c540f44967914d6fcc024c` (SUPPLY, DATA, FEEDS,
ASSURE, A03/A08 and SSDF PS.2), `python3 -B -m unittest discover -s scripts`
passed 20 tests. Disposable signatures exercised all 17 review slots, the
independent security key requirement and unsafe trust file rejection.
Trivy staging now checks the locked timestamps against archive metadata.
`scripts/test_private_bundle.sh` passed two builds and activation with
temporary keys. An edited file and regenerated local checksum pass local
consistency but fail `verify --prefix` against the signed external package.
Changed permissions and unlisted directories also fail. The release manager
must authenticate installer and media independently. The security reviewer
must verify the actual lab evidence and identity behind each key.

## Product and security traceability matrix

IDs also link to the [threat model](threat-model.md). Evidence refers to paths
under pkg unless specified. A reference to tests covers only what they exercise.

| ID | Phase | Evidence and status | Open acceptance work or blocker |
|---|---|---|---|
| CI | P0 | Merged 40aece9, tested df800da Gitleaks, Go advisory, build identity, SBOM and manifest checks. Merged be61e3a, PR #1. Validation workflow, module integrity, vet, build, test, race and parser fuzz checks. SSDF PO.4/PW.7/PW.8 | **security, disconnected** · Finish reviewed Semgrep and container gates and private deployment rollback. The two-pass Gosec job is implemented. Require it in branch protection. Require checks through branch protection. Complete authenticated web and API coverage. Private CD with rollback. Retest every defect. |
| ENGINE | P0 | Merged 1b07951, isolated inert OCI pair. Tested 240d6f0 saved reports from four formats with synthetic data. Merged ada2d48 (PR #10), tested 72fc8d7 offline CycloneDX pair only. Merged 8a8100a (PR #8), tested ee428d4 isolated startup only. Implemented native CLI and existing ingest readers. See [engine requirements](multi-engine-performance.md). | **scanners** · Connect general workload workers to all four engines including live Clair and its dedicated database. The inert profile remains bounded. Complete and validate native, Trivy, Clair and Grype coverage, profiles, isolated local services, Java/.NET, other ecosystems, SBOM, secrets, malware and configuration. Require exact-version review before tool distribution. |
| JOBS | P0 | Merged ddddf47 via PR #28. Tested 3eba6df signed intake and renewal. Merged d7c441d via PR #25. Tested 29545f2 persistent saved assessment intake, worker leases and bounded retry. Merged 0c5f153 (PR #11). Tested 9ad81c2 Linux adaptive admission and authenticated local restart cache. Tested 72fc8d7 offline batch admission, cancellation, feed-keyed evidence reuse and partial results. Tested ee428d4 concurrent version checks, process isolation and resource controls. The three-engine inert OCI pair passed at 1b07951. General four-engine workload orchestration remains open. T2/T5 | **scanners, database** · Carry shared acquisition, budgeting, isolation and cache controls across actual distributed engine runs. Saved jobs have a separate recovery path. Resource-aware concurrency, shared acquisitions where valid, CPU/memory/disk/network limits, digest/platform keys, separate inventory and feed-aware caches, cancellation, deadlines, progress, backpressure, capped retries and crash recovery. Test interrupted jobs, partial failures, outages, pressure and cache poisoning. |
| REPORT | P0 | Merged c778f60 (PR #12). Tested 240d6f0 [offline exchange](unified-reporting.md#import-saved-scanner-results) and signed policy regression. Merged 4ea101b, tested ab26331 signed snapshots and independent inventory.  Merged 74aa072, tested 726f25f overlap, shared lineage and signed decisions. Merged a3eb2da (PR #2), tested 954cfce, report/portfolio_test.go and cmd/krino/report_test.go, T3. [Versioned interface and demo](unified-reporting.md#offline-assessment-reports) | **scanners, security** · Exercise the implemented portfolio on independently adjudicated cross-engine data. Confirm all combinations of container, Kubernetes, VM, application, host and AI workloads. Validate advisory aliases, comparable coverage, shared lineage, stale data, verified false positives, disagreements and adjudication. Never infer a false positive from absence. |
| ACTION | P0 | Tested 6f89ba7 [isolated test orders and rollback evidence](assessment-console.md#isolated-candidate-orders-and-rollback-evidence). Tested c092c2e joint change estimates and review prerequisites. Tested 76f618f owner assignment, UTC deadlines, exception expiry, two-person closure attestation and reopening. Tested 17c080a snapshot-bound testing requests, separation of duties and decision history. No execution. Merged a3eb2da. Tested TestPortfolioTotals and TestDispositionNeedsReview. Exact proposed change counts, source dispositions and conflicts. Existing plan and brief packages | **remediation** · Connect coordinated decisions to authorized rollout and independent rescan. Cross-application remediation optimization, dependencies, ownership, due dates, exceptions, approval history, expiry and closure/reopen proof. Keep observed evidence separate from inferred outcomes. |
| RISK | P0 | Tested c092c2e shared priorities and disputed context. Tested 17c080a explained review order using supplied evidence. Calibration open. Merged 74aa072, tested 726f25f export of source priority with required explanation and optional impact. Implemented prioritize, ssvc, brief and plan | **scanners, security** · Complete calibration against independent outcomes before relying on forecasts. Validate human explanations, missing inputs, CVSS, EPSS and dates, KEV, SSVC, reachability, runtime, exposure, privileges, business impact and blast radius. Require calibration evidence for forecasts. |
| HISTORY | P0 | Merged a3eb2da. Tested TestPortfolioComparison. Implemented reeval, feed and runtimeevent | **database, scanners** · Complete live incremental collection and dependency updates. Check retention and drift under interruption. Continuous and incremental reassessment, drift and dependency mapping, evidence retention, immutable snapshots, saved filters and audit history. Verify regression reopening and failed coverage. |
| EXPORT | P0 | Tested 17c080a browser PDF and XLSX. Cross-reader and larger portfolio validation open. Merged a3eb2da. Tested JSON, CSV, offline HTML, TestPortfolioExportSafety and TestPortfolioBundle. Existing SARIF path. T3, CWE-79/1236, ASVS 5.0 V1 | **security, database** · Check implemented formats in downstream readers, including scoped access and filters on large portfolios. Reconcile executive, operations, technical and audit views. PDF, Excel, applicable SARIF, owner/environment/cluster/time filters, authorization, redaction, accessibility and print checks. |
| UX | P0 | Tested c092c2e shared change drill-down. Merged 00c940d (PR #15). Merged 4948b92 (PR #13). Tested 2aa0807 onboarding, keyboard navigation and application drill-down. Tested 17c080a [assessment workspace](assessment-console.md), task search and drill-down on synthetic inputs. Merged CLI task search in be61e3a. Tested synthetic offline report. | **security, identity** · Verify the guided dashboard with assistive technology and the site's authenticated workflow. Accessible homepage asking “What are you looking to do?”, four guided workflows, natural-language search, secondary all-tools page, onboarding, troubleshooting, defaults, advanced disclosure and accurate capability states. |
| BENCH | P0 | Measured 567eb73 two-tenant scaling and database restart. Measured f765d5a combined tree on saved assessments. Measured ceac59e saved assessment queues only. Fixed metadata pair measured at 72fc8d7. Broad accuracy blocked on independent ground truth. Reporting and diagnostic startup measurements below. | **scanners** · Complete representative corpus and instrument live trials, including aggregate resource accounting. Reproducible comparison of native, Trivy, Clair, Grype and combined results. Vulnerable/patched, vendor backport, multiple OS and language ecosystems, distroless, multi-architecture and varied sizes. Precision, recall, FP/FN, coverage, p50/p95 duration, CPU, peak memory, disk, network, cold/warm, sequential/concurrent. No consensus or count proxy for correctness. |
| FEEDS | P0 | Merged 9adf467 via PR #30. Tested 8603697 signed private offline import. Tested 05d1091. Trivy pin expires 2026-12-15 01:16:37 UTC. Earlier deadlines below are historical. Tested 3eba6df scheduled policy revision invalidation. Merged abf3f0c via PR #18. Tested 22c521b2d9c0cb14ac25e8db9681bedba36956dc, Trivy valid through 2026-12-14 13:00:50 UTC exclusively. Verified publisher and mirror, staged archives with feed_lock.py stage DIR --check-parent, 9 Python tests plus go test -count=1 ./internal/advisoryfixture ./internal/evidencebatch passed. Grype unchanged. Merged 8cd984d (PR #14), Trivy and Grype refresh. Tested 1b9e6cd Trivy refresh. Tested a88a386 refresh review, snapshot reuse and 0e98440 parent comparison. Merged 4ea101b, tested ab26331 completed-run revision and lineage checks.  Tested feed/TestNeverSyncedIsNotCleanAndIsBlocking, TestFailingSourcesBackOffButAreRetriedWithinTheCap, reeval/TestFailedRefreshIsReported. T1 | **disconnected, scanners** · Test site mirrors, trusted promotion and outage response. Never extend a locked expiry. Signed disconnected updates, rollback resistance, stale/offline source drills and authenticated lineage. |
| INPUT | P0 | Tested 240d6f0 bounded result imports, suppression handling and file publication. Merged 4ea101b, tested ab26331 signed input boundaries.  Merged 8e62a51, tested 6bf0ebc input boundaries, TestPortfolioRejectsAmbiguity, FuzzPortfolio, verify/validate_test.go. T2/T3, ASVS 5.0 V1/V2/V5, CWE-20/78/400 | **security, scanners** · Extend adversarial coverage to each additional worker and parser. Complete isolated malicious archive, traversal, symlink, expansion bomb, unsafe deserialization, resource exhaustion, command injection, untrusted output and cache integrity cases. |
| ACCESS | P0 | Tested c9e98a4 [certificate policy requirements](assessment-console.md#policy-constrained-certificate-enrollment). Tested 29545f2 per-login database scope and role enforcement. Tested fa040fd direct issuer CRLs and sender-constrained access tokens. Tested 76f618f CA-issued URI binding, overlapping pins, retirement and local leaf revocation. Tested 17c080a local mutual TLS, scoped roles and original JSON isolation. Merged 8e62a51, tested 6bf0ebc credential scope and transport, integrate/TestSecretsAreReferencesNeverValues and TestASecretFileOthersCanReadIsRefused. T4, CWE-532/732 | **security, identity, remediation** · Verify denials and credential rotation across real authorities and networks. Credential rotation, expiry, unavailable registry, redaction, network outage, unauthorized remediation and privilege escalation drills. |
| SUPPLY | P0 | Merged 6fda053, offline activation. Tested 847cb1c private CLI, platform and OCI package with offline verification. Tested f5dfa50 Linux amd64 OCI archive, linked SBOM and offline statement verifier. Tested 1c13f7f reproducible trimmed CLI, linked SBOM, unsigned in-toto statement and detached test signature verification. Merged 40aece9, tested df800da CLI module inventory. Blocked on pinned tool and feed clearance, private registry and signing identity. T1, SSDF PS.2/PS.3, SLSA | **disconnected, security** · Assemble rights-cleared dependencies with authorized signatures and provenance. The evaluation excludes production dependencies. Digest-pinned minimal OCI builds, signed standalone binaries and images, provenance, SBOM, notices, offline verification, complete disconnected bundles. Check [third-party policy](third-party-integration-policy.md), transitive dependencies, trademarks, redistribution and data rights with human counsel. |
| DEPLOY | P0 | Merged 626d869 via PR #27. Hosted Helm parity checks passed. Tested f5dfa50 [platform worker and console](../deploy/platform/README.md) Kustomize output and worker on Docker. Tested 3ccce22 chart parity for offline result import only. Tested 0d282ab [offline import overlays](../deploy/results/README.md) by rendering only. Merged 537ccb5 (PR #9). Validated offline worker on hosted Docker at 84844f9. Tested 8bef56f offline integrity reader and [worker overlays](../deploy/integrity/README.md). Implemented Containerfile and Kustomize. Merged 40aece9, tested df800da deploy/limits_test.go, deploy/privileges_test.go and both Kustomize renders. T6 | **podman, kubernetes, openshift** · Validate the existing profiles under actual runtime restrictions and site upgrade procedures. Helm, render/install/upgrade/rollback tests on rootless Podman, restricted Kubernetes and OpenShift restricted-v2 with arbitrary non-root UIDs, seccomp, dropped capabilities, read-only root, resource limits, network policy, RBAC, credential mounts and isolated optional agents. |
| OPS | P0 | Tested 29545f2 database readiness and offline recovery. Tested f1d94c9 tenant-only metrics, dedicated monitor role and fixed event logs. Tested 76f618f offline preflight and tenant review recovery. Tested 17c080a bounded local request handlers and review history recovery. Not started for platform-wide service guarantees | **database, kubernetes, openshift** · Qualify site failover, alert delivery and service operations. Health/readiness probes, structured redacted logging, metrics, graceful shutdown, bounded recovery, secure defaults, safe upgrades and minimal dependencies. |
| VERIFY | P1 | Merged 892974c, lab execution client. Merged 17f7467 via be61e3a and 194673a via 74f61728314313e758fbb9a6325b4cb3a0b84327 (PR #3). Exact manager output, runner limits, scoped summaries, interruption handling and CLI exit gates. T6 | **remediation, podman** · Supply the independent lab runner and integrate rollout, observed rollback and post-change verification. Real manager and Podman validation, signed evidence, rootless candidate isolation, regression tests, authenticated human approvals, authorized rollback, fleet grouping and worker cleanup. |
| KUBE | P1 | Tested b5ad11d [UTC inventory scheduling](operator.md#scheduled-inventory). Merged ac4c83b via PR #31. Tested 393bce4 [signed operator handoff](operator.md#signed-namespace-inventory) to PostgreSQL. Merged b278ca61ad3ca28d6c3a5f70b6600cb4a523f991 via PR #20 (Validation 49155961297 and Worker isolation 49155961250 passed, manual Podman skipped). Tested 0a23699 saved multi-cluster Pod inventory. Tested 3fc60d7 namespace inventory reconciliation, expiry and group-authorized admission. Merged 86f5c3e via PR #17. Tested ddb349f offline NetworkPolicy coverage and cluster evidence projection. Implemented operator planning and admission components. Tested admission/TestWebhook. T6 | **kubernetes, openshift** · Connect due inventory to full assessment execution and continuous policy evaluation. Live controller acceptance, scheduled workload execution, transport and cluster worker acceptance, RBAC and network exposure assessment, continuous compliance, multicluster and admission lifecycle tests. |
| RUNTIME | P1 | Tested e5f70e9 [independently signed Falco handoff](collection.md#independent-falco-handoff). Merged ae15e071a1bc2de7bf28c883cb6faa55d566a7a4 via PR #21 (Validation 49156663166 and Worker isolation 49156663159 passed, Podman skipped). Tested 0a23699 scoped Falco JSON records. Implemented runtimeevent and correlate. T6 | **runtime** · Connect the isolated sensor and event signer to the tested evidence boundary. Live Falco delivery, independent sensor permissions, runtime evidence validation, coverage and loss. |
| INFRA | P1 | Tested 0a2f9e9 [offline inputs](collection.md#extracted-disks-and-rpm-inventory). Merged 8d15359 via PR #35. Tested 792bb0c dpkg-query and saved DISM ingestion. Tested 0a23699 physical and guest package baselines with vCenter, Prism v3 and KubeVirt identifiers. Tested ddb349f guest and host release, patch and inventory evidence. Existing asset model and synthetic Windows bundle | **linux, windows, vmware, nutanix, kubevirt** · Finish live guest and vendor collection and safe snapshot acquisition. Offline parsers require extracted data. Linux/Windows host and VM support, supported offline disks, SSH/WinRM and vendor data. Validate modular VMware, Nutanix and OpenShift Virtualization integrations on disposable labs. |
| AI | P2 | Tested 0a2f9e9 [offline inputs](collection.md#extracted-disks-and-rpm-inventory). Merged bd112b3 via PR #34. Tested de30e76 DSSE and inert artifact measurement. Tested 0a23699 multi-device, inference TLS, CycloneDX and in-toto subject checks. Tested ddb349f inert manifests, accelerator inventory and inference posture. Not started for complete AI assurance. T2 | **ai** · Complete GPU and inference collection beyond imported inventory and inert provenance checks. AI discovery, GPU/CUDA, model artifacts and provenance, inference security and optional authorized testing. Require GPU lab and inert model fixtures. |
| POLICY | P2 | Tested 0a2f9e9 [offline inputs](collection.md#extracted-disks-and-rpm-inventory). Merged 6e9da7f via PR #32. Tested ac28e41 single-subject OSCAL 1.1.3 draft generation and re-import. Merged 19c1ffa5ab12df567b393add9c01c762350067c1 via PR #22 (Validation 49157352116 and Worker isolation 49157351931 passed, Podman skipped). Tested 2edd1ef scoped control file ingestion. Tested ddb349f normalized manual and automated control claims, exceptions, expiry and missing evidence. Tested 76f618f per-kind gap and fingerprint counts. No control verdicts. Tested assessment readiness indicators at 17c080a. Blocked on approved content and baselines | **compliance** · Integrate entitled benchmark runs and validate crosswalks against approved revisions. OpenSCAP, DISA STIG, CIS, NIST SP 800-53 and 800-171, CMMC, POA&M, OSCAL, XCCDF, OVAL and checklists. Independent authorization for regulated use. |
| API | P2 | Merged 6e1ca84, signed broker authentication context. Tested 7ded15c [interactive device read](assessment-console.md#interactive-device-sign-in-on-a-managed-workstation). Merged ea9ad54 via PR #33. Tested b528035 signed stream dashboard and digest-bound downloads. Merged 43df273 via PR #26. Tested bdac2b4 mTLS console with tenant-scoped PostgreSQL review history. Tested fa040fd scoped OAuth clients on mutual TLS. Tested 76f618f history scope and key redaction. Tested two-tenant certificate access and approval endpoints at 17c080a. Partial implementation for database-backed workloads. T4, ASVS 5.0 V4/V6/V7/V8, CWE-89/918/862 | **identity, security** · Complete browser sessions and native SAML beyond upstream broker support. Verify card lifecycle and distributed limits. OIDC, SAML, CAC/PIV, tenant isolation, RBAC, session and authentication bypass, object/property/function authorization, SSRF, SQL injection, API inventory, rate and business-flow limits, unsafe upstream consumption, audit logs and distributed workers. |
| DATA | P2 | Merged b806b0b via PR #36. Tested 66a38c9 offline dump and audit authentication. Merged 0831771 via PR #29. Tested 173f171 full audit export and prefix checks. Tested bdac2b4 schema 3 review append and restore. Merged d7c441d via PR #25. Tested 29545f2 PostgreSQL migrations, forced tenant isolation and isolated backup restoration. Tested f1d94c9 review prefix checkpoints. Tested 76f618f encrypted per-snapshot backup and isolated restore with trusted digest. Tested private single-writer local ledger at 17c080a. Partial implementation for saved assessments. T5 | **database, disconnected** · Validate recovery against site objectives, retention and key policy. Versioned migrations, integrity and cryptography, backups, restore, disaster recovery, measured recovery objectives, offline operation and audit retention. |
| CONNECT | P2 | Implemented existing integrate and github modules. T4 | **identity, security, scanners** · Complete outstanding optional provider adapters and prove consumer interoperability. Optional ticketing, SIEM, automation, GitOps, CI/CD, registries, cloud, identity and virtualization connectors. Interoperate with CycloneDX, SPDX, SARIF, VEX and OSCAL without requiring replacement of customer systems. |
| ASSURE | Release | Partial internal controls and [administrator suite](administrator-acceptance.md) tested at 670816c. Independent verification blocked. Engineering [threat model](threat-model.md), [security plan](security-test-plan.md) and partial control mapping only | **security** · Complete product-wide requirement coverage and independent testing beyond isolated endpoint regressions. Enumerate applicable OWASP Top 10:2025, API Top 10:2023, ASVS 5.0, NIST SSDF, MITRE CWE, SLSA and infrastructure controls with requirement IDs, tests, exceptions and owners. Include design, misconfiguration, cryptography, software integrity, supply chain, logging and exception handling. Run isolated authenticated DAST, adversarial testing and independent penetration assessment. |
| REVIEW | Release | Blocked. [Architecture](architecture.md), [operating guide](running.md) and [deployment gates](deployment-release-gates.md) are inputs | **security, disconnected** · Obtain independent technical, licensing, procurement and release decisions on the exact distribution. Complete technical diligence package with architecture, API, dependency and license inventories, reproducible builds, benchmark and security evidence, installation, disconnected support, upgrades, rollback and operations. Require independent review, legal clearance and live infrastructure evidence. |

## Control action interchange · December 14

Tested `ac28e41e281b8c90968e8a57f69726e819bf4af0` with a local
CLI build. `make lint`, `go test -count=1 -race ./cmd/krino ./pkg/report ./pkg/control`
and `python3 -B scripts/check_poam.py "$KRINO" "$SCHEMA"` passed.
The offline round trip checked the NIST 1.1.3 POA&M schema with SHA-256
`e404043fef9cc6108c0e895932f513043d54f28457b4eb02e74dc0cff1215e16`,
0600 output, overwrite rejection, item identity and evidence digest.
The first validation attempt stopped on a Python regex incompatibility.
The test uses ECMAScript for the schema's Unicode property escapes.
No schema rules were removed. `go test ./pkg/report -run '^$' -fuzz
'^FuzzPOAM$' -fuzztime 15s -parallel 2` passed with 29,155 executions
after adding small seeds. This is parser coverage, not a load benchmark.

The draft fails on missing actions, duplicate IDs, stale snapshot digests,
wrong subjects and approval fields. Risks stay open. Independent review of
semantics, approved control mappings and content, enterprise interchange,
authorization, acceptance by a receiving system and scale remain open.

## Standalone build evidence

SUPPLY, CI · `1c13f7f753a8301efe1a0d32448e70c980d64655`. In two clean
checkout paths, `GOPROXY=off python3 -B scripts/cli_provenance.py build DIR`
and `cmp` reproduced the same linux/amd64 binary, CycloneDX inventory of
27 linked Go modules plus the standard library and in-toto statement.
CLI SHA-256 `659d7d657cd6c7d932c83cee6612f9cee1227ddaf55da0b06746576fecee0555`.
Verified a detached **disposable test signature** on the exact generated
statement using OpenSSL 3.5.7. `python3 -B -m unittest discover -s scripts`
passed 10 tests including wrong key, revision and tampered artifact
rejection. [Private procedure](cli-build.md). The same host and Go cache
were used. Independent rebuild, production signer custody, OCI signing,
distribution clearance and SLSA assessment remain open. No release issued.

## Registry, archive and saved report safeguards

Code `6bf0ebc95f658a413d309b13b27e34ac3113770c` on `74f61728314313e758fbb9a6325b4cb3a0b84327`.
Go 1.27.4 linux/amd64. Local tests used synthetic data and loopback fixtures.

- Before the fix, TestRepositoryScope showed credentials escaping a namespace.
  TestLayerBudgetAtBoundary accepted partial reads at 1,024 and 2,048 bytes.
  TestRejectUnsafeLayerPaths accepted seven invalid entry names.
- After the fix, `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `go test -count=1 ./...` and `go test -race -count=1 ./...` passed.
  Both suites exercised 43 packages with tests.
- TestCredentialTransportBoundary, TestRejectAmbiguousCredentials,
  TestCredentialInputLimits, TestCompressedLayerOverBudget and TestReportBoundaries
  cover synthetic T2/T4 cases. Saved imports are limited to 16 MiB, depth 64,
  one million tokens and 100,000 JSON objects. The Trivy reader requires schema 2.
- Open work includes actual registries, helpers and rotation, external engines,
  worker isolation, aggregate budgets, archive interoperability and independent
  security testing. These results do not establish end-to-end scanner coverage.

## Verification integrity evidence

Code 194673a on base a3eb2da, Go 1.27.4 linux/amd64. These tests use synthetic
fixtures and the Go test binary as a bounded subprocess. No live Podman build.

- Before the fix, TestSimilarVersionCannotPass reproduced an incorrect pass for a longer version with the same prefix. TestRunnerFailureIsInconclusive reproduced three passes with warnings after failed logs, cleanup or baseline. TestNegativeTimeouts reproduced two accepted invalid durations.
- After the fix, `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`, `go test -count=1 ./...` and `go test -race -count=1 ./...` passed. Both suites exercised 43 packages. Local loopback fixtures enabled.
- TestExactPackageEvidence, TestBoundedCommand, TestRenderOmitsRawProcessOutput, TestVerificationExit, TestPrivateVerificationSummary and TestVerificationScopeAndPartialResults cover T2/T3/T6, including CWE-400/532/732. See [evidence limits](fix-verification.md#automation-and-saved-evidence).
- Manual failure path from the repository root with an empty executable search path and the synthetic bundle returned inconclusive, exit 1 and two mode 0600 files. Reproduce with the following shell commands. The intentionally missing Podman client prevents execution of a build.

```sh
d=$(mktemp -d)
PATH="$d" bin/krino verify --bundle testdata/example-bundle.json --finding CVE-2022-37434 --work-dir "$d/fix-test"
echo "$?"
stat -c '%a %n' "$d/fix-test/"*
```

## Offline report evidence

PR #2 was validated by [GitHub Actions](https://github.com/radmike78/scanner/actions/runs/48902194591) on 65d88ac and merged as a3eb2da.


Code 954cfce on base be61e3a, Go 1.27.4 linux/amd64, GOMAXPROCS=4.
No added modules. Local results apply only to these tests and synthetic fixtures.

- `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`, `go test -count=1 ./...` and `go test -race -count=1 ./...` passed. Both suites exercised 43 packages with tests. Local httptest listeners enabled.
- `go test ./pkg/report -run '^$' -fuzz '^FuzzPortfolio$' -fuzztime 15s -parallel 2` passed 134,244 executions. No coverage percentage implied.
- `go test ./pkg/report -run '^$' -bench '^BenchmarkPortfolio$' -benchmem -count=3` measured 34,315 / 30,215 / 32,710 ns per read and aggregation, 19,393–19,397 allocated bytes and 148 allocations per operation. The 2,129-byte synthetic input is memory-resident. These figures measure reporting only.
- The demo reconciled 6 observations to 4 instances and 3 advisories. A proposal covers 3 instances across 2 assets. A competing proposal remains unresolved. Inputs are synthetic, with no external ground truth.
- Open issues include trusted scope, redaction of free-form identifiers, aliases, independent adjudication, full tenant authorization, and verification of upstream feed age. No release exceptions approved.

## Foundation evidence (PR #1)

Linux amd64, two CPU quota, Go 1.27.4 verified against the Go download checksum.
Base 580c511. Initial sandbox denied loopback fixture listeners. With local listeners enabled,
umask 0077 prevented creation of the intended world-readable test fixture. Explicit chmod now
exercises both modes. Production access checks were unchanged.

Before the verifier fix, seven invalid evidence cases passed and one was incorrectly classified
as a failed candidate. All eight now yield inconclusive in TestIncompleteVerification.
A build and race run overlapping edits failed during compilation. Discard those results.

At 938ebdd, `go mod verify` (unchanged lockfiles), `make lint`, `CGO_ENABLED=0 make build`,
CLI smoke checks and `go test -count=1 ./...` passed (43 packages with tests).
Fifty sequential CLI starts for the verification query during concurrent builds measured
16.36 ms p50 and 64.50 ms p95 wall time, 0.145 CPU seconds total and 9648 KiB maximum
child RSS using Python perf_counter and getrusage. This measures CLI startup only.

`go test -race -count=1 ./...` passed all 43 tested packages at 938ebdd.
The following bounded fuzz runs passed on unchanged parser sources during development.
Execution counts do not measure coverage.

- `go test ./pkg/rpmdb -run '^$' -fuzz '^FuzzRead$' -fuzztime 15s -parallel 2` ran 2,733 cases. Throughput stalled after three seconds. Investigate in a dedicated run.
- `go test ./pkg/collect -run '^$' -fuzz '^FuzzFunctionTableHeader$' -fuzztime 15s -parallel 2` ran 318,001 cases.

## Credential, archive and input boundaries

[PR #4](https://github.com/radmike78/scanner/pull/4) code
`6bf0ebc95f658a413d309b13b27e34ac3113770c`, head
`54203a35f5bd4f8e87a4b50aa80cbc2d16555536`.
[Validation](https://github.com/radmike78/scanner/actions/runs/48920163529)
passed including race and all three fuzz checks. Merged as
`8e62a51f19e7a44391fe15d785f8ae7fad183f83`.

## Coverage and review evidence

Code `726f25feb1ad429792e01ec55f64163f0bf3f96e` on the PR #4 merge.
Linux amd64, Go 1.27.4, GOMAXPROCS=4. Synthetic inputs only.

- Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `go test -count=1 ./...` and `go test -race -count=1 ./...`
  (43 tested packages each with local test listeners).
- Passed `go test ./pkg/report -run '^$' -fuzz '^FuzzPortfolio$' -fuzztime 15s -parallel 2`
  with 159,484 executions. Throughput stalled in the last interval.
- `go test ./pkg/report -run '^$' -bench '^BenchmarkPortfolio$' -benchmem -count=3`
  measured 37,031 / 34,289 / 36,385 ns per report aggregation, 24,947–24,954
  B/op and 167 allocations/op. Includes added overlap fields. No external
  engine, accuracy, cold-cache or scheduling measurements.
- TestPortfolioOverlap and TestSignedReview cover duplicates, missing results,
  partial evidence, source disagreement, signature tampering, scope and expiry.
  An OpenSSL Ed25519 synthetic decision verified via the report CLI, retaining
  six observations and reducing one estimate from three instances to two.
  Offline Chromium at 390 and 1280 px checked counts, keyboard disclosure,
  overflow, coverage warnings and zero network requests with local sockets enabled.
- Still open are authenticated intelligence lineage, validation with real
  external results, independent review of evidence, custody and revocation of
  reviewer keys, risk calibration, isolated deployment and penetration testing.

### Advisory remediation for the reporting branch

Local Go advisory snapshot dated 2026-12-11 21:51:05 UTC, archive SHA-256
`67c6de7baab4bbcd65ab825ad0d10bb57ad2e7cca45fa7219fb84b42f568aae2`.
Used govulncheck v1.11.0 against a local copy with GOPROXY disabled.

- `govulncheck -db file://$DB -C cmd/krino -scan=module` returned exit 3
  on Go 1.27.4 (GO-2026-7037, 7038, 7039, 7049, 7051 and 7052).
  `9d811eedb83c13ba98278968757654548d25e7fc` requires Go 1.27.5.
  Linux amd64 download SHA-256 matched Go's published
  `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`.
- CLI module checks then passed. The broader
  `govulncheck -db file://$DB -scan=package -test ./...` returned exit 3
  for the x/net variants of GO-2026-7051 and GO-2026-7052.
  Reviewed x/net v0.64.0's Go BSD license and module manifest.
  `99d0acc44009da6b7a63f6ebcd53029ee8c460bb` updates this indirect
  dependency. Both checks returned zero findings after the updates.
  These are published dependency matches. Reachability was not assessed.
  Recheck against a current database before release.

## Reporting and toolchain merge

[PR #5](https://github.com/radmike78/scanner/pull/5) head
`dd120c204d54bd726f924cbb21ead4ff4bb181dc` passed
[Validation](https://github.com/radmike78/scanner/actions/runs/48921525906)
including race and three fuzz checks. Merged as
`74aa072373958721cbd7bbd396465361da9772e1`, tree equality verified.
The Go 1.27.5 patch with x/net v0.64.0 passed local uncached unit and
race tests in 43 packages each.

## Additional CI and deployment controls

Code `df800daf8436fc8a77372d84c8ca4510f864b1b9` on the PR #5 head.
[Reproduction instructions](deployment-release-gates.md#reproducing-the-validation-checks).

- Go 1.27.5 Linux amd64, GOMAXPROCS=4. Passed module verification, lint,
  static build, three Python tests, `go test -count=1 ./...` and
  `go test -race -count=1 ./...` (43 tested packages each).
- Pinned Gitleaks returned zero matches for the reachable history.
  Both govulncheck gates passed with the advisory snapshot documented
  above. Kustomize rendered 14 base and 8 admission objects. No cluster used.
- TestWorkloadLimits initially failed for unbounded scratch space, then
  missing CPU and temporary storage limits. Added limits and requests and
  passed source tests. Resource sizing remains unvalidated under load.
- CLI SHA-256 `7a6372feb042feddb474c34ee21e31b45dd252da43b8e784baaf81ef4efa591c`.
  Generated inventory of 11 linked modules plus stdlib passed local
  Draft7Validator validation against the CycloneDX 1.6 schema with SHA-256
  `1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f`.
  Private Actions retention still requires a main push. No signing or
  SLSA attestation. No waiver of the remaining release gates.

## CI and deployment merge

[PR #6](https://github.com/radmike78/scanner/pull/6) head
`07e79a4c40417a5fe793d72644ae3b02abb9602d` passed
[PR checks](https://github.com/radmike78/scanner/actions/runs/48928609865).
Merged as `40aece91af64d67716c42d1cd0f3334e81f9bf84`.
[Main validation](https://github.com/radmike78/scanner/actions/runs/48929046764)
passed all three jobs. GitHub listed private artifact `krino-linked-modules`
16597051802, ZIP SHA-256
`30d64630e3fa031a2d0cfc8afb61165820e626ea96f04b6d3ddca3bd50a30347`.
Retention is time-limited. Signing and provenance verification remain open.

## Signed snapshot coverage checks

Code `ab26331d2c68a5da01978ceaa86713832ca13dc2` on the PR #6 merge.
Linux amd64, Go 1.27.5, GOMAXPROCS=4. See the
[coverage contract](unified-reporting.md#verify-a-signed-snapshot-against-independent-coverage)
and T3 trust boundary. These tests use only synthetic data.

- The declared-only gate accepted a reduced input containing one complete
  engine. TestTrustedScope restores the other six missing runs from protected
  inventory. TestReportGateUsesFullPolicy checks exit status after filtering.
- TestRejectInvalidPolicyOrEvidence, TestAuthenticatedInputs and
  TestAuthenticatedComparison check time boundaries, altered bytes, key
  separation, unapproved metadata and comparison consistency.
- Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `python3 -B -m unittest discover -s scripts` (3 tests), CLI build
  evidence generation, `go test -count=1 ./...` and
  `go test -race -count=1 ./...` (43 tested packages each), and
  `scripts/check_secrets.sh`.
- OpenSSL 3.5.7 detached Ed25519 signatures verified in the CLI. Exported
  JSON, CSV and HTML retained the three original gaps, a reduced input
  returned six, and one modified byte caused rejection with empty stdout.
- 20 fresh CLI processes verified and aggregated 1,000 synthetic assets
  with one completed run each, no observations, JSON captured by the parent.
  Wall time measured with Python perf_counter_ns including startup and file
  reads was 16.978 ms median, 21.517 ms nearest-rank p95. No scanner
  performance, correctness or cache conclusions.
- Open work includes independent key custody, revocation, replay protection,
  authenticated feed contents, producer integrity and multi-tenant access
  controls. Policy files require independent distribution and protection.

## Trusted coverage merge

[PR #7](https://github.com/radmike78/scanner/pull/7) head
`f35d1d57496b52714f2f31cacf4f8682c7af3212` passed
[validation](https://github.com/radmike78/scanner/actions/runs/48931925501)
and merged as `4ea101bec7918e719e1237fbd7575c0b2cb890c6`.
[Main checks](https://github.com/radmike78/scanner/actions/runs/48932499810)
passed all three jobs.

## Engine startup controls

Code `ee428d4eeb6f4b14b7cd3a01857a594463f452f9` on the PR #7 merge.
See [isolation and test prerequisites](multi-engine-performance.md#isolated-startup-check).
Local Linux amd64, Go 1.27.5, GOMAXPROCS=4, two-CPU quota and 8 GiB cgroup.
The host initially lacked the three tools and Podman. Normal sandbox policy
prevented user namespace mapping. With approved local execution, namespace
creation and the Docker server version check succeeded. The startup tests
used Bubblewrap alone. No daemon socket or production credentials were mounted.

- Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `python3 -B -m unittest discover -s scripts`, CLI build identity checks,
  `go test -count=1 ./...` and `go test -race -count=1 ./...` (44 packages
  with tests in each run, loopback fixtures enabled). No module changes.
- `bin/krino engine-check --tools-dir "$TOOLS" --progress --rounds 2` verified
  Krino, Trivy 0.77.0, Grype 0.122.1 and Clairctl 4.9.0 twice. Identical
  pinned bytes were reused on round two. Observed isolation failures in the
  restricted sandbox returned nonzero with no fallback to unisolated execution.
- `python3 -B scripts/engine_startup.py "$TOOLS" --samples 5` passed budget,
  missing binary, symlink, invalid executable, deadline and active SIGTERM
  checks. The initial test depended on a missing procfs children file.
  The final harness checks direct child identity via procps and verifies
  that the launcher is reaped.
- Medians from five pairs of startup trials. One slot took 716.36 ms first
  and 358.82 ms repeat. Two slots took 463.26 ms first and 252.24 ms repeat.
  Combined two-round CPU medians were 0.730 and 0.748 seconds respectively.
  Child high-water RSS across the harness was 327,444 KiB, not a sum of
  simultaneous memory usage. OS page caches were uncontrolled.
- **Milestone remains open.** No end-to-end image scan, authenticated feed,
  shared image, scan-result cache, Clair server, real-result reconciliation
  or accuracy and scan performance validation. A full acceptance lab still
  needs an isolated registry, approved image fixtures, independent expected
  findings, a disposable Clair service with PostgreSQL, approved advisory
  data and dedicated resource accounting. No compatibility or release claim.

## Worker isolation evidence · DEPLOY, JOBS, T2, T5

- PR #8 merged as `8a8100ae055cd6a4d7c043070daa53b4d45d9f0a`.
  Main Validation run [48935532086](https://github.com/radmike78/scanner/actions/runs/48935532086)
  passed. Startup checks only.
- Tested `8bef56f15bf2a4fb1f30f823ffe9995413f19bf6` with Go 1.27.5.
  Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `python3 -B -m unittest discover -s scripts` (3 tests), CLI build identity
  and linked SBOM checks, `go test -count=1 ./...` and
  `go test -race -count=1 ./...` (45 packages with tests each),
  `scripts/check_secrets.sh` and `scripts/dependency_checks.sh` including
  both worker renders and Go module and package checks against the
  2026-12-11 21:51:05 UTC advisory snapshot.
- TestRegistryIntegrity retrieved the generated text-only fixture by digest
  from a disposable loopback registry. Missing and substituted bytes were
  rejected. TestLocalBlobs exposed an in-tree symlink acceptance defect,
  fixed with per-component no-follow opens. Cancellation, FIFO, structure
  and size limits and control parsing passed.
- **Validated on hosted Docker only.** PR #9 head
  `84844f971e65464081c3a17ca34cd4b2c8ab7f2d`,
  [disposable-oci job 150645451849](https://github.com/radmike78/scanner/actions/runs/48978498002/job/150645451849).
  `scripts/worker_integration.sh docker` passed TestContainerWorker on
  Ubuntu 24.04. Both UID 65532 and UID 12345 verified three objects at
  `sha256:30e7cc1ee0cdf91ea71be7e1170aaa6e8014849e0bea1015dc7083dacdacab17`.
  The altered layer produced a nonzero exit with no receipt. The manual
  rootless Podman job was skipped. Both local renders were repeatable and
  rejected short, zero, uppercase, tag-only and suffixed pins in both
  positions (20 negative cases).
- **Blocked locally.** `scripts/worker_integration.sh docker` correctly
  refused to issue a receipt. Local rootless Docker exposed 2 CPUs and
  8 GiB instead of 0.5 CPU and 128 MiB, with unlimited PIDs. A separate
  Bubblewrap 0.12.0 probe could not create a nested namespace under the
  dropped-capability profile. No local Podman or live cluster validation.
  See the [administrator prerequisites](../deploy/integrity/README.md).
- **ENGINE and BENCH remain open.** No workload scans, ground truth,
  detection or scan performance results from this integrity check.

## Fixed metadata comparison · ENGINE, JOBS, BENCH, DEPLOY

PR #9 merged as `537ccb5c4715c0436426ea1249c9cfa0d4b61d37`.
[Worker](https://github.com/radmike78/scanner/actions/runs/48979269350)
and [Validation](https://github.com/radmike78/scanner/actions/runs/48979269352)
passed on main.

Tested `72fc8d7d61c0435efe064c857c05853e0dfb0d6b` on Linux amd64 with Go
1.27.5. Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
`python3 -B -m unittest discover -s scripts` (3 tests), build identity and
linked SBOM checks, `go test -count=1 ./...` and `go test -race -count=1 ./...`
(47 packages with tests each), `scripts/check_secrets.sh` and
`scripts/dependency_checks.sh`. Go advisory database updated 2026-12-11
21:51:05 UTC. Regular Go tests skip TestOfflinePair outside its closed lab.

TestOfflinePair passed separately in a networkless Bubblewrap namespace
with read-only fixtures and feeds, a 32 MiB temporary filesystem and two
CPUs available. Real Trivy 0.77.0 and Grype 0.122.1 and Krino's native OSV
matcher evaluated the same two single-component metadata documents. Trivy
reported CVE-2021-44906 and Grype reported GHSA-xvch-5gv4-984h with the
same CVE alias. Real Grype output exposed a string-valued SBOM file target.
The reader now accepts that variant without opening the path and retains
image object validation. The Trivy reader now preserves its version.

The [published advisory](https://github.com/advisories/GHSA-xvch-5gv4-984h)
specifies the 1.x boundary. For this advisory alone, all three matchers
and their union each yielded TP 1 (1.2.5), TN 1 (1.2.6), FP 0 and FN 0.
All draw on the same intelligence. This pair tests interoperability only.
Krino used a single projected OSV entry. No independently labeled corpus,
installed package, executable, inventory discovery or runtime validation.
The portfolio retained three observations and a shared lineage under one
instance. Trivy listed 1.2.6 and 0.2.4, Grype proposed 1.2.6. Preserve the
conflict. The merged priority was schedule with unknown EPSS, reachability
and exposure. Clair was unavailable and contributed one coverage gap even
on the fixed record.

| Metadata | Slots | Result cache miss, wall ms | CPU ms | Cache hit, wall µs |
|---|---:|---:|---:|---:|
| 1.2.5 | 1 | 1740.103 | 1776.789 | 7 |
| 1.2.5 | 3 | 1642.345 | 1781.797 | 11 |
| 1.2.6 | 3 | 1651.495 | 1756.791 | 5 |
| 1.2.6 | 1 | 1713.928 | 1769.407 | 6 |

One local measurement per cell. CPU includes the test process and waited
children. Measurements cover batch execution and output validation. They
exclude feed acquisition and import, native DB loading and final portfolio
conversion. Hits replay in-memory evidence without starting tools. OS page
caches were uncontrolled. No broad speedup, p95 or image performance claim.

Private Actions workflow **Offline advisory regression** runs the fixed pair
on changes to the harness or ingestion paths, and by manual dispatch. Requires
a disposable Linux x64 hosted Docker runner, public release and feed read
access, Go modules, sufficient disk for both databases and a 4 GiB container
limit. No secrets or custom image input. The job fails closed when pinned
data expires or becomes unavailable. The initial Trivy deadline of 2026-12-13 07:06:32 UTC
was superseded by the refresh below. Grype age validation remains enabled. No release deployment depends on this test fixture.

**Milestone open.** No full image inventory or workload adapters, Clair
server or PostgreSQL validation, independent detection benchmark, durable
worker cache or multi-host scheduling. No live rootless Podman, Kubernetes
or OpenShift acceptance. Retain the private runner and cluster prerequisites
in the [worker guide](../deploy/integrity/README.md).

The initial hosted import [failed](https://github.com/radmike78/scanner/actions/runs/48981285358/job/150654519132)
when SQLite exhausted temporary space and cleanup could not remove the
fixture directory. `dcef0a192e7bffe299b64348e7990c1e691ea814` separates
temporary disk for index creation, caps file size during import and
corrects host-side cleanup. Matching retains only 32 MiB of scratch and
read-only databases. Also tested both existing integrity Job renders against
the worker's CPU, memory and scratch ceilings. The Podman harness requires
cgroup v2 before building. Its runtime test remains pending.

Follow-up on `3bc8d91ab760e9fbbcd1dbe39fdb35fd633d32dc` repeated the
isolated test five times. The medians below supersede the single trial
for comparison. Concurrent execution used more CPU and was slightly slower
in these samples. No performance improvement demonstrated.

| Metadata | Slots | Miss median ms | CPU median ms | Miss maximum ms | Hit median µs |
|---|---:|---:|---:|---:|---:|
| 1.2.5 | 1 | 1783.533 | 1857.746 | 1955.099 | 10 |
| 1.2.5 | 3 | 1855.683 | 2030.605 | 2976.315 | 31 |
| 1.2.6 | 1 | 1726.876 | 1761.595 | 1951.346 | 13 |
| 1.2.6 | 3 | 1738.508 | 1890.363 | 3226.562 | 10 |

All five repeats passed. The same two cases were reused, so the count of
distinct labeled examples remains two. Local database directories occupied
2,006,134,925 and 3,792,715,874 apparent bytes for Trivy and Grype
respectively, including the imported indexes. No external network interface
during matching. Setup traffic and local aggregate peak memory were not
measured. No claim of disconnected production support.

[Hosted job 150655378648](https://github.com/radmike78/scanner/actions/runs/48981556630/job/150655378648)
passed on the same 3bc8d91 revision after the import fix. The private
Docker test confirmed both boundaries and one coverage gap. Uncached
single-slot and three-slot wall times were 1446.669 and 1396.068 ms
for 1.2.5, 1441.328 and 1404.251 ms for 1.2.6. The comparison container
reported a cgroup v2 high-water mark of 53,768,192 bytes across the whole
suite. This omits the separate database import container and may exclude
pages already charged to other cgroups. No per-engine RSS inference.

## Feed refresh and evidence controls · FEEDS, JOBS, T1, T2, T5

PR #10 merged at `ada2d4873dde046662dc3ef333c3783e41460bee`.
[Validation](https://github.com/radmike78/scanner/actions/runs/48982486053),
[worker isolation](https://github.com/radmike78/scanner/actions/runs/48982486056)
and [offline regression](https://github.com/radmike78/scanner/actions/runs/48982486072)
passed on main. The actual end-to-end image milestone remains open.

- `a88a3862dfbe474f84e0a505767044c7aef3c00c` refreshed the regression
  database identity. The authenticated GHCR manifest and Google mirror
  agreed on Trivy layer SHA-256
  `131da89dedc1774c31c6e00efa4fb3867c8baecdb0a8d6063e38e2c185f215e9`.
  The verified metadata expires **2026-12-13 13:08:19 UTC**. The Anchore
  listing confirmed the current Grype pin. Locally reproduced the proposed
  lock byte for byte and verified two subsequent offline archive reuses.
  [Review and stage procedure](multi-engine-performance.md#offline-regression-feed-maintenance).
  Scheduled reviews require a human-reviewed pin update before expiry.
  Independent provider signatures, live scheduled-run evidence and
  authenticated disconnected distribution remain pending.
- `9ad81c27dab5c5ab98b0d064c42081636030e89f` passed `go mod verify`,
  `make lint`, `CGO_ENABLED=0 make build`, CLI build identity and SBOM
  verification, `go test -count=1 ./...` and `go test -race -count=1 ./...`
  (47 packages with tests each), `scripts/check_secrets.sh` and
  `scripts/dependency_checks.sh` including both Job renders. Go advisory
  snapshot 2026-12-11 21:51:05 UTC. The private integration runs separately.
- `go test -race -count=10 ./internal/evidencebatch` passed. Small input
  selected one slot. Larger simulated inputs selected one to three slots
  under different CPU, memory, storage and I/O conditions. No new speed
  or throughput claim. Tested encrypted restart, revocation generation,
  scope separation, tampering, deadlines, interrupted writes, changed feeds,
  unsafe file types, partial failure and retry. Production key management,
  distributed recovery and large-workload tuning remain open.
- `0e98440aac9c257685b891b2af0e9ed4f118f122` adds the merge-parent
  review gate. `python3 -B -m unittest discover -s scripts` passed nine
  tests including negative feed, manifest, archive and cache cases.
- Security traceability covers parts of OWASP Top 10:2025 A03/A04/A08,
  API4:2023 and ASVS 5.0 V5/V11/V14. These are local component controls
  for integrity, resource management and storage. No authenticated dynamic
  web/API testing, independent assessment or compliance certification.
  No new Podman, Kubernetes, OpenShift, Clair/PostgreSQL or real OCI
  workload acceptance evidence. Keep the original acceptance requirements.

[Hosted integration job 150689960996](https://github.com/radmike78/scanner/actions/runs/48992473232/job/150689960996)
passed on 9ad81c2 with the refreshed archives. Both small records selected
one slot, completed with an empty store and were reused after reopening.
The comparison container reported 54,743,040 bytes at its cgroup peak.
The separate import step is excluded. This verifies the isolated regression
and local evidence flow only.

### 2026-12-13 · Offline evidence exchange and feed maintenance

- PR #11 merged at `0c5f15300d657a68385ab11719502942a8fdbed2`.
  Main runs [validation](https://github.com/radmike78/scanner/actions/runs/48993359909),
  [worker isolation](https://github.com/radmike78/scanner/actions/runs/48993359853)
  and [offline regression](https://github.com/radmike78/scanner/actions/runs/48993359912)
  passed. [Pin review](https://github.com/radmike78/scanner/actions/runs/48993411605)
  also passed.
- FEEDS · `1b9e6cd008578ab5e01d356621654c3506b1ddfa` replaces the
  prior Trivy deadline. Reviewed publisher and mirror candidate from
  `python3 -B scripts/feed_lock.py propose DIR` and passed
  `python3 -B scripts/feed_lock.py stage --check-parent DIR`. Trivy
  metadata expires **2026-12-14 01:11:50 UTC**. Grype unchanged.
  Maintain the review gate before the next expiry.
- ENGINE / REPORT / INPUT · `60ff109ef62dfef1d1960ba5d7660453a02692f3`
  and `240d6f089a9ad3e900eaad5f9669108b898eacc1`. Tested four synthetic
  saved formats, manifest and inventory binding, negative claim handling,
  rejected unsupported suppression lists, fingerprint and alias retention,
  signed snapshot tampering, private output and JSON/CSV/HTML. The example
  has six observations, three instances, one conflicting fix and three
  incomplete runs. No independent false-positive determination. Partial
  coverage of T2/T3, CWE-20/79/400/1236 and ASVS 5.0 input/output controls.
- DEPLOY · `0d282abead3f9cc7e1347dc022fb894838a8428b` adds the Docker and
  protected Podman synthetic harness and optional Jobs. Kustomize render
  checks passed for both platforms. Require independent live admission,
  network, storage and resource-limit checks per the linked deployment guide.
- Local Linux amd64, Go 1.27.5 at `240d6f089a9ad3e900eaad5f9669108b898eacc1`.
  Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `python3 -B -m unittest discover -s scripts` (9), build_evidence.py
  (11 linked modules), `go test -count=1 ./...` and
  `go test -race -count=1 ./...` (47 packages each),
  `go test -race -count=10 ./internal/evidencebatch`,
  `scripts/check_secrets.sh` and `scripts/dependency_checks.sh` (Go
  advisory snapshot 2026-12-11 21:51:05 UTC). Passed
  `go test ./pkg/report -run '^$' -fuzz '^FuzzResultImport$' -fuzztime=20s -parallel=2`
  with 30,766 executions.
- BENCH · Same commit, AMD EPYC 9V74, GOMAXPROCS=4.
  `go test ./pkg/report -run '^$' -bench '^BenchmarkResultImport$' -count=3 -benchmem`
  measured 576295, 600728 and 597669 ns/op with 68906, 68830 and 68841
  allocated bytes/op respectively. In-memory import of 6,514 synthetic
  bytes only. No disk, network, scanner, accuracy or peak RSS claim.
- Still open for an authorized external lab and independent reviewers:
  real workload orchestration and feed validation for all four engines,
  isolated Clair/PostgreSQL and private registry acceptance, independently
  labeled corpus and cold/warm concurrency resource measurements. A platform
  administrator must provision the approved rootless runner, restricted
  clusters, signing identities and trust policy. Authenticated web and API
  tests, independent penetration testing and human legal review remain open.

### 2026-12-13 · Saved assessment workspace

- PR #12 merged at `c778f600f823f490eac79eae23afd58e84749410`. Main
  [validation](https://github.com/radmike78/scanner/actions/runs/49065285624),
  [Docker worker](https://github.com/radmike78/scanner/actions/runs/49065285526)
  and [metadata regression](https://github.com/radmike78/scanner/actions/runs/49065285561)
  passed. The automated worker confirmed complete, incomplete and rejected
  imports. The manual Podman job did not run.
- Product and Go tests at `17c080a7606015535e8e2645399073e6670cc16b`.
  Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
  `python3 -B -m unittest discover -s scripts` (9), build_evidence.py
  (11 linked modules), `go test -count=1 ./...` and
  `go test -race -count=1 ./...` (48 passing packages each),
  `scripts/check_secrets.sh` and `scripts/dependency_checks.sh` (Go
  advisory data 2026-12-11 21:51:05 UTC). No new Go or browser runtime
  dependencies. The optional browser test uses local development tools.
- Browser harness at `cc4b1e000b0bc920236a2377c955cc3ecfb25ce9` against
  the 17c080a binary. `python3 -B scripts/console_browser.py --outputs DIR`
  passed with Playwright 1.62.0 and Chromium 156 at 320, 390, 768 and 1280
  pixels. Verified task and keyboard navigation, filters, claim provenance,
  mixed Kubernetes/VM/AI gaps and literal display of hostile markup with
  no requests. Read back a two-page synthetic PDF and compared all 17 × 53
  Excel evidence cells with CSV using openpyxl. Automated print and Excel
  checks do not establish accessibility or cross-client fidelity.
- T3/T4/T5 · TestConsoleTLS uses real loopback TLS with ephemeral test
  certificates and two synthetic tenants. Covers anonymous, expired and
  unassigned access, scope and role enforcement, original evidence, CSRF,
  unknown fields, body limits, review transitions and stale revisions.
  TestConsoleRecovery covers concurrent writes, key reuse, writer locking
  and corrupt state. TestWorkbook and TestReviewOrderAndEscaping cover
  spreadsheet and HTML boundaries. Partial OWASP Top 10:2025 A01/A04/A05/
  A07/A10, API Top 10:2023 API1–API5, ASVS 5.0 V1/V3/V4/V6/V8/V12,
  CWE-79/352/400/639/862/1236. See the [threat model](threat-model.md).
- Administrators must provision managed PKI, independent people and keys,
  trusted storage, protected backups and revocation procedures. Validate
  browser certificate selection, recovery, tenant boundaries under load,
  audit integrity, IAM, real remediation and rollback separately. Require
  independent OWASP assessment, accessibility testing and legal review.
  Retain the private registry, four-engine workload, Clair/PostgreSQL,
  independently labeled corpus, rootless Podman, Kubernetes and OpenShift
  acceptance gates above. No live workload, compliance or production claim.

### 2026-12-13 · Application review, identity and recovery

- PR #13 merged as `4948b92b5c5521adf948fabbe93ac74863c50acc`.
  [Validation](https://github.com/radmike78/scanner/actions/runs/49109796420)
  and [worker](https://github.com/radmike78/scanner/actions/runs/49109796362)
  passed on main.
- FEEDS · `6e1d9dc735e3a44cbdbd627c223c12f66ca1ba21` merged via PR #14
  as `8cd984dcc11d2b408d8553da7571186ac6d74cdf`. Reviewed publisher and
  mirror agreement with `python3 -B scripts/feed_lock.py propose DIR`,
  staged using `python3 -B scripts/feed_lock.py stage DIR --check-parent`.
  The new Trivy deadline is **2026-12-14 07:11:10 UTC**. Grype updated
  2026-12-13 06:22:24 UTC. The next promotion still requires review.
  Passed on main with [offline regression](https://github.com/radmike78/scanner/actions/runs/49111308486),
  [validation](https://github.com/radmike78/scanner/actions/runs/49111308478)
  and [worker](https://github.com/radmike78/scanner/actions/runs/49111308453).
- `76f618f70fc55b5e15e91086df2287c483ec4c3f` passed `go mod verify`,
  `make lint`, `CGO_ENABLED=0 make build`, build_evidence.py (11 linked
  modules), `python3 -B -m unittest discover -s scripts` (9),
  `go test -count=1 ./...` and `go test -race -count=1 ./...` (48 packages
  each), `scripts/check_secrets.sh` and `scripts/dependency_checks.sh`.
  Go advisory data dated 2026-12-11 21:51:05 UTC.
- `2aa08071cf342588f4c954a406e3934dc86ba69f` corrected input names found
  in browser testing. `python3 -B scripts/console_browser.py --outputs DIR`
  passed at 320, 390, 768 and 1280 pixels. Checked offline rendering of an
  authenticated synthetic page at 320, 390 and 1280, including the seven
  prior events, visible form labels and rejected empty closure digest.
  The browser form and TLS requests were tested separately. Retain manual
  keyboard, screen reader, contrast and enterprise browser acceptance.
- Local compiled CLI smoke test used four disposable TLS 1.3 client
  identities with URI SANs. The eight-event audit survived authenticated
  backup, restore to a new private directory and restart byte for byte.
  The restored case reopened. The finding and incomplete run counts
  remained unchanged. Review closure records a human claim only.
- T3/T4/T5 · TestLifecycle, TestConsoleTLS, TestEnterpriseIdentity and
  TestArchive cover owner and tenant scope, stale or conflicting decisions,
  exception expiry, distinct reviewers, pin rotation, revocation, history
  redaction, ciphertext modification, wrong tenant or key, digest mismatch,
  competing writer and no-overwrite recovery. Partial OWASP Top 10:2025
  A01/A04/A07/A08/A10, API Top 10:2023 API1/2/3/5/6, ASVS 5.0 V4/V6/V8/V11/V12,
  CWE-287/294/345/639/862. No blanket ASVS or compliance claim.
- [Administrator procedures](assessment-console.md#offline-upgrades-and-encrypted-recovery)
  require managed PKI, independent reviewers, archive keys, separate trusted
  revision storage and tested recovery volumes. Independent penetration
  testing, enterprise federation, automated revocation, full disaster recovery,
  regulated evidence, approved workload benchmarks, live four-engine OCI
  orchestration, private registry, Clair/PostgreSQL, rootless Podman and
  restricted Kubernetes/OpenShift acceptance remain open.

### Candidate and rollback evidence · December 14

Implementation 6f89ba7367e42fa6c56a3352089bdbe7c887e192 passed
`make lint`, `go test -race -count=1 ./internal/console ./cmd/krino-platform`
and `scripts/test_platform.sh`. TestDatabaseConsole (0.25 s) checked PostgreSQL
approval, digest, finding and current checkpoint. TestCandidateEvidence
checked separate synthetic signatures, test failure, foreign order,
incomplete coverage, duplicate sources, baseline mismatch and log tampering.
These are evidence-interface tests only. A release engineer must review
the candidate independently and run an isolated exercise with retained
engine outputs and restoration logs. Human closure stays an attestation.
Production execution, real rollback, independent post-deployment collection
and acceptance remain open. No performance claim.

## Assessment and remediation increment · 2026-12-13

- PR #15 merged as `00c940dad1edec473d9688c4065ee659edc155e9`.
  [Validation](https://github.com/radmike78/scanner/actions/runs/49112493160)
  and [worker isolation](https://github.com/radmike78/scanner/actions/runs/49112493202)
  passed. The protected Podman exercise was skipped.
- RISK, ACTION, UX, EXPORT · `c092c2e504ee87b684886360e66b956f76622b39`
  adds [shared priorities and review waves](unified-reporting.md#risk-evidence-and-joint-remediation-review).
  Unknown context stays explicit. Do not combine assertions from distinct
  observations to infer public exposure with active high-impact code.
  An application filter withholds the cross-application order.
- Local development run on Linux amd64 with Go 1.27.5. `make lint`,
  `CGO_ENABLED=0 make build`, `go test -count=1 ./...` and
  `go test -race -count=1 ./...` passed (48 packages with tests each).
  `python3 -B -m unittest discover -s scripts` passed 9 tests. The first
  Chromium run exposed horizontal overflow at 390px. After wrapping
  links, `python3 -B scripts/console_browser.py --outputs DIR` passed
  at 320, 390, 768 and 1280 pixels. Synthetic coordination exports
  matched across all 14 rows and 60 columns of CSV and Excel Evidence.
- `go test ./pkg/report -bench '^BenchmarkCoordination$' -count=1`
  measured 223,438 ns/op, 33,640 B/op and 438 allocations/op in one run
  for the two-application synthetic portfolio. This measures parsing
  and reporting only. It provides no scanner or fleet performance claim.
- Still open are calibration, trusted dependency discovery, independent
  remediation proof, large-portfolio tests, live scanner and deployment
  acceptance, accessibility and security review. The active feed lock
  retains its 14 December 07:11:10 UTC Trivy freshness deadline.

## AI · Offline provenance verification · December 14

Tested `01d2824` with regression coverage at
`de30e76edbdf7e451f183dfba58400a55daaff30`.
The offline CLI hashes an inert local artifact only after authenticating
the in-toto DSSE payload under an independently pinned Ed25519 key and
checking the approved SLSA builder identifier, subject and inventory.
It reports a producer measurement. Unsafe format warnings and coverage
gaps remain. No model interpreter, new dependency or remote service is used.

Local `make lint`, `go test -count=1 ./...`, `go test -race -count=1
./cmd/krino ./pkg/report`, `go build -o "$CLI" ./cmd/krino` and
`python3 -B scripts/check_model.py "$CLI"` passed. OpenSSL 3.5.7 signed
a disposable test statement for 77,824 inert bytes. Cases include
mismatched keys, changed bytes, symlinks, missing predicate fields,
ambiguous signed subjects, size limits and rejection before artifact I/O.
No performance or safety inference is drawn. Authorized builder governance,
revocation, full predicate validation, independent verification, real GPU
and inference testing remain open.

### Isolated runtime evidence · December 14

Implementation 57da23b14e839cfa01739e69c6cdfe0026d9e6de integrated with
scheduled inventory at e5f70e9671b7585beb2e244bbd39d0d8250f7b65.
`make lint`, `go test -race -count=1 ./pkg/operator ./pkg/report ./cmd/krino`
and `scripts/test_platform.sh docker` passed. TestOperatorDatabaseHandoff
took 0.10 s on the disposable PostgreSQL instance and retained all four
scanner gaps. TestIndependentFalcoEvidence rejected re-signed count edits
and use beyond the oldest alert deadline. This tested JSONL, separate
signers and tenant intake. Runtime administrators must test live sensor
isolation, source integrity, event loss, delivery latency and key custody.
No live runtime coverage or scanner performance measurement.

## Workload and control evidence increment · 2026-12-13

- PR #16 merged as `7fc13a0ee587ae0452490a7c4950466e3507eb0b`.
  [Validation](https://github.com/radmike78/scanner/actions/runs/49137141797)
  and [worker isolation](https://github.com/radmike78/scanner/actions/runs/49137141730)
  passed on main. The manual rootless Podman job was skipped.
- KUBE, INFRA, AI, POLICY · `ddb349f3ba91576775cd6ecfa8a2966f9acb7f37`
  implements [offline checks](unified-reporting.md#offline-workload-and-control-evidence)
  and finding drill-down. Five synthetic assets produced 26 independent
  posture and control records, three advisory instances and five incomplete
  scanner runs. The Excel Evidence sheet matched CSV across 41 rows and
  60 columns. Only inert model descriptions entered the process.
- T2, T3, T6 · Fixed matching an absent service label to an empty value.
  Reject duplicate keys, oversized cluster inputs, deeply nested lists,
  invalid policy selectors, ambiguous model claims, cross-kind metadata
  and invalid controls outside a presentation filter. Network selections
  do not assert CNI enforcement. Existing Kubernetes label library reused.
  No additional Go modules or third-party executables required.
- `go test ./pkg/report ./pkg/kube -count=1 -bench '^BenchmarkWorkloadEvidence$'`
  passed. One linux/amd64 run measured 730,012 ns/op, 57,131 B/op and
  403 allocations/op parsing the five-asset synthetic portfolio.
  `python3 -B scripts/console_browser.py --outputs DIR` passed at 320,
  390, 768 and 1280 pixels after distinguishing the visible heading and
  live status in the browser assertion. No live throughput claim.
- External gates include controlled Kubernetes and OpenShift inventories,
  operator reconciliation, admission lifecycle, RBAC and network enforcement,
  Falco isolation, hypervisor and offline disk labs, GPU test hardware,
  independent model provenance review, licensed policy content and
  independently adjudicated compliance evidence. POA&M, OSCAL, XCCDF,
  OVAL and checklist interchange remain open. No authorization claim.
- `make lint`, `CGO_ENABLED=0 make build`, `go test -count=1 ./...`
  (48 packages with tests) and
  `go test -race -count=1 ./pkg/kube ./pkg/integrate ./pkg/report ./internal/console ./cmd/krino`
  passed locally.

### Offline workload and reviewed content inputs · December 14

PR #38 merged at 015d51b0a6b0cf526898d2f97d86163a1009f698
(Validation 49206401205, Worker isolation 49206401180). PR #39 merged
at a28763b3a0acd31f67a878148df12b990f0401ae (Validation 49206964119,
Worker isolation 49206964057). Both passed automated PR workflows.
The manual Podman job was skipped.

At 0a2f9e9559ab815cf2bd4be318aaa1ceb7ffa45c, `make lint`,
`go test -race -count=1 ./pkg/report ./pkg/control ./cmd/krino` and
`go test ./pkg/report -run '^$' -fuzz '^FuzzPackageExport$' -fuzztime 15s -parallel 2`
passed (8,649 executions). After integrating #39 at f53f8d1158fe87ec5264e0fda74896bd4147baaf,
`go test -count=1 ./pkg/report ./pkg/control` passed. Covered extracted
dpkg status, RPM versions, management page identity, device UUID duplicates,
toolkit versus runtime, approval signature, rule omissions and expiry.
No external software, model, disk or licensed content executed. Guest
administrators must confirm extraction integrity and management-to-guest
identity. AI owners must check real devices and loaded libraries. Compliance
owners must approve licenses, run OpenSCAP and verify mapped results.
No performance, live collection or certification claim.

## INFRA · Offline package intake · December 14

Tested `792bb0c9f3d25087e0a7813fd6205644707ecf8f` with
`make lint`, `go test -count=1 ./...` (51 packages passed),
`go test -race -count=1 ./cmd/krino ./pkg/report`,
`go build -o "$CLI" ./cmd/krino` and
`python3 -B scripts/check_packages.py "$CLI"`. All passed. Debian
dpkg-query 1.22.22 read a disposable two-package database. One installed
package counted, a removed record was excluded and one required version
was absent. Changing the export failed digest verification. A synthetic
DISM export tested installed and superseded package handling. Pending
installations, duplicates, mixed sources, wrong OS, wrong VM identity
and row limit violations failed closed. No live guest or raw disk was used.

The existing physical, vCenter, Prism and KubeVirt identity checks bind
supplied inventory to the assessment. These exports cannot establish origin,
package completeness, patch status, vendor supersedence or vulnerability
accuracy. Require approved acquisition, OS and hypervisor labs, Windows DISM
interoperability, safe offline disk handling and independent performance tests.

## Operations, deployment and assurance increment · 2026-12-13

- PR #17 merged at `86f5c3e2751fccc439de9721e0fdd01c50901b4e`.
  Main [validation](https://github.com/radmike78/scanner/actions/runs/49138846327)
  and [worker isolation](https://github.com/radmike78/scanner/actions/runs/49138846203)
  passed. PR #18 merged at `abf3f0c1227d45d8f851430bb4aab2979b47d16a`
  after [offline metadata matching](https://github.com/radmike78/scanner/actions/runs/49138220486)
  passed. Live four-engine acceptance remains open.
- ACCESS, DATA, OPS · `f1d94c9debd78362445bd1297594e78b9d4a3695`.
  [Monitor isolation and checkpoints](assessment-console.md#monitoring-without-report-access).
  `go test -race -count=3 ./internal/console ./cmd/krino`, `make lint`
  and `CGO_ENABLED=0 make build` passed. Five disposable TLS identities
  exercised the CLI. Missing anchored history and a mismatched checkpoint
  failed, a matching restore retained eight events byte for byte and a
  subsequent ninth event replayed. Chromium completed the eight-step
  workflow. A local `go test ./internal/console -run '^$' -bench '^BenchmarkReadyLedger$' -benchmem`
  measured 146.2 ns/op and zero allocations for the in-memory state probe
  at 4,096 events. Excludes HTTP, scheduling and TLS.
- DEPLOY · `3ccce2212df8fb163956426af17c3c19e0b7325b`.
  `scripts/test_results_chart.sh` passed semantic parity with Kustomize
  for Kubernetes and OpenShift controls and Jobs. Tested negative
  configuration cases and Helm v4.3.3 strict lint. `GOPROXY=off scripts/test_result_import.sh docker`
  passed locally on Docker 29.9.2 for complete, incomplete and rejected
  input. No network, no added capabilities, no host scanner access.
  The chart deploys only offline saved-result import. Full platform Helm,
  signed private images, provenance and live restricted installations are open.
- SUPPLY · `f4b715ad180fd644f7d1efb1d54136c6de28921f`.
  `govulncheck -mode=binary` identified GO-2026-7052, 7051, 7049, 7039,
  7038, 7037 and 5932 in the stock Helm v4.3.3 Linux binary with the
  2026-12-11 21:51:05 UTC advisory archive. The new CI gate builds a
  separately pinned tool, verifies modules and scans that binary before
  rendering. [Inventory and limits](third-party-integration-policy.md#private-manifest-tests--2026-12-13).
  Check the CI result for the exact revision before accepting the tool.
- ASSURE · T2, T4, T5, T6. TestConsoleTLS, TestArchive, TestCheckpointPrefix,
  TestResultImportChart and FuzzPortfolio cover scoped monitoring, denied
  report and decision access, redaction, ledger integrity, guarded
  deployment and bounded input. Partial OWASP Top 10:2025 A01/A02/A03/A08/A09,
  API Top 10:2023 API1/3/4/5, ASVS 5.0 V4/V8/V13/V16, CWE-200/345/532/862,
  SSDF PW.4/PW.8 and PS.2. No SLSA level, full standard or compliance claim.
  Independently protected checkpoints cover only the anchored prefix.
  Remote IdP, disaster recovery, key custody, audit retention, worker
  recovery, licensed content, independent penetration testing and legal
  clearance remain open.
- `34fe662d946e6853c3b4926521e5b49acca3fbed` extends the portfolio
  fuzzer. A local 15s run ended during baseline collection. A subsequent
  `go test ./pkg/report -run '^$' -fuzz '^FuzzPortfolio$' -fuzztime 2500x -parallel 1`
  completed 2,500 executions including the 193-case baseline, with no
  failed invariant.

- KUBE, ACCESS, DEPLOY · `3fc60d7113ac33bb7187d3bc9bb9b2ebe96492ca`
  based on PR #19 merge `7745fdb2a3ea3fa6e5b8581062984581271652c2`.
  Local `make lint`, `CGO_ENABLED=0 make build`, `go test -count=1 ./...`
  (48 packages with tests), `go test -race -count=3 ./pkg/operator ./pkg/admission ./pkg/kubeclient ./deploy`
  and Kustomize builds of deploy and deploy/admission passed. Feed archive
  staging with `python3 -B scripts/feed_lock.py stage /tmp/krino11/archives --check-parent`
  passed. Loopback TLS covered status write conflicts, pagination, token
  rotation, cancellation, partial failure and recovery. Fixed metadata-only
  override authorization, enforced checks on owned pods and removed unused
  cluster and Job grants. `go test ./pkg/operator -bench PodInventory -benchmem`
  measured 45,659 ns per in-memory selection of 1,000 pods, 0 allocations,
  linux/amd64. Excludes API calls, scanner execution and live load. An
  administrator must revoke any previous cluster binding, pin a private
  image, and exercise CRD admission, projected credentials, disruption,
  exception expiry and dry-run rollout on Kubernetes and restricted-v2.
  No leader election, job scheduling, runtime collection or live scan claim.

- KUBE, RUNTIME, INFRA, AI · `0a23699771c2a2653568a960628a7b52ddffa394`
  [Collection interfaces](collection.md). Local lint, static build and full
  uncached Go suite passed (48 tested packages). `go test -race ./pkg/report ./cmd/krino`
  passed. `go test ./pkg/report -run '^$' -fuzz '^FuzzCollection$' -fuzztime 15s -parallel 2`
  passed with 353 executions, a short smoke test only. TestCollection,
  TestVendorBindings and TestAttachCmd cover digest and identity mismatch,
  time bounds, private output, field minimization and unchanged coverage.
  `go test ./pkg/report -bench '^BenchmarkCollection$' -benchmem` measured
  395,130 ns/op, 54,395 B/op and 364 allocations for four saved workloads,
  linux/amd64. No scanner performance claim. External administrators must
  validate guest-to-inventory mapping, offline disks, advisory applicability,
  GPU and inference sources and Falco delivery, isolation and loss. Automated
  collection, live fleet management, signed provenance verification and
  independent detection testing remain open.

- POLICY, INPUT · `2edd1efe450116e3a9251370b75ddecbeac11fea`
  [Supported projections](collection.md#control-evidence). Local
  `make lint`, `CGO_ENABLED=0 make build`, `go test -count=1 ./...`
  (49 tested packages) and `go test -race ./pkg/control ./pkg/report ./cmd/krino`
  passed. `go test ./pkg/control -run '^$' -fuzz '^FuzzXML$' -fuzztime 15s -parallel 2`
  passed 86,256 executions. Rejected directives, multiple roots, mixed
  subject identity, foreign attributes, duplicate claims and overrides.
  The built CLI attached an XCCDF failure to guest-linux in testdata/workloads.json
  and the resulting JSON report contained its source digest and automated
  failure. `go test ./pkg/control -bench XCCDF -benchmem` measured
  26,307 ns/op and 4,816 B/op for one rule on linux/amd64. Fixture tests
  cover data projection only. Obtain approved benchmark material, schema
  validators and representative isolated OpenSCAP and OSCAL environments.
  Full POA&M interchange, signed content and independent review remain open.

- ACCESS, API · `fa040fd9c969340a6b8c5ad5a8fcc1c2c54662aa`
  [Managed clients](assessment-console.md#managed-client-federation).
  Local `make lint`, `CGO_ENABLED=0 make build`, `go test -count=1 ./...`
  (49 tested packages) and `go test -count=2 -race ./internal/console`
  passed. TestTokenScope, TestFederatedTLS and TestRevocationPolicy use
  test keys, loopback TLS, two tenants and a private signed test CRL.
  Invalid issuer, audience, time, scope, subject, signature, certificate
  binding, duplicate authorization headers, expired lists, delta CRLs
  and revoked access failed closed. A token cannot override a monitor
  role. `go test ./internal/console -run '^TestTokenScope$' -bench CertificateToken -benchmem`
  measured 94,117 ns and 2,053 B per verification on linux/amd64 before
  CRL lookup, excluding TLS. External issuer, administrative trust pin
  rotation, smart cards, interactive OIDC, SAML, high availability,
  protected configuration rollback resistance and independent review
  remain open. This does not establish ASVS compliance.

### Integrated PostgreSQL utilization and feed failures · December 14

Implementation a575cdddb8eb5426e0d3261e59693b221b565008 passed
`scripts/test_platform.sh docker benchmark` in the integrated tree
c9efaed9d94890c98ed90670ba2723bfab495976. Each batch processed four
saved reports for each of two concurrent tenants. The two-asset trial
included a 0.4875 s database stop through restored TLS readiness.
Rejected a correctly signed capture from a retired feed without publishing
a current assessment. The harness clears inherited libpq connection
overrides before creating the disposable PostgreSQL cluster.

| Assets/job | Jobs/s | Worker CPU s | Peak summed worker RSS KiB | DB active ms | Hits / reads | WAL bytes | Database growth bytes | Queue p95 ms blue / green | Dashboard ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 234.51 | 0.0179 | 24912 | 44.778 | 5091 / 155 | 81968 | 40960 | 652.51 / 637.85 | 10.59 |
| 16 | 140.18 | 0.0424 | 31204 | 55.820 | 6848 / 1 | 132488 | 237568 | 105.20 / 95.45 | 13.95 |
| 64 | 79.93 | 0.1054 | 34156 | 82.813 | 12283 / 0 | 508704 | 491520 | 121.02 / 112.41 | 22.15 |
| 256 | 30.72 | 0.3808 | 42168 | 136.387 | 33133 / 0 | 1946416 | 1810432 | 226.09 / 205.26 | 49.37 |

The sampling window spans worker startup through drain after preloading.
pg_stat_database reported 52 commits, zero rollbacks, zero deadlocks and
zero temporary bytes in each window. Active time sums sessions, including
measurement overhead. WAL is the cluster insertion position delta. Shared
buffer misses can hit the OS cache. Worker RSS excludes PostgreSQL.
These brief tests do not establish production capacity or scanner speed.

Local tree 04aa7c288e54b29c0e68908d481de5d51b3dc682 combined #38 through
#45. Passed `go mod verify`, `make lint`, `CGO_ENABLED=0 make build`,
`python3 -B -m unittest discover -s scripts`, `go test -count=1 ./...`,
`go test -race -count=1 -p 2 ./...`, `scripts/test_platform.sh docker benchmark`
and `scripts/test_private_bundle.sh`. Reproducible unsigned evaluation ZIP
SHA-256 ccd56e4bccca697a3ab8b558955a31b49fc36e6a177e78c795cac563643733fe.
PR #43 merged 545bc239774d678535f6213d84a689b8120ba78c after Validation
49208974703 and Worker isolation 49208974700. PR #44 merged
3cefce95a21e3417f9c234f563dc26719267ea69 after Validation 49209193765
and Worker isolation 49209193776. Manual Podman skipped.

PR #46 head 5a2b1813fc327f682bdf1589b65f1e009f8888d9 passed private
Offline advisory regression 49209953907. TestOfflinePair took 8.59 s.
One versus three slots took 1.449197 / 1.405738 s for 1.2.5 and
1.451390 / 1.399417 s for 1.2.6 without result reuse. Cached wall times
were 7–59 microseconds. These fixed metadata measurements omit live OCI
workloads and Clair. No detection accuracy conclusion. Locally,
`scripts/test_feed_handoff.sh MEDIA SNAPSHOTS` rejected hard-linked media
as designed and passed with independent 0400 archive copies, a disposable
signer and byte-matched active filenames.

### PostgreSQL assessment service

DATA, JOBS, OPS, ACCESS · `29545f2c4b84130a4dc72c7885a15ca405310ec9`
on [PR #24](https://github.com/radmike78/scanner/pull/24) merge
`5b5c0189960150f10ab4642b4416c011dca82706`. [Provisioning and recovery](platform-storage.md).
Local `scripts/test_platform.sh` passed with PostgreSQL 17.12 on an
isolated peer-authenticated socket. TestPostgres ran under the race detector
in 35.40 s including real 30 s lease expiry. Two tenants, simultaneous claims,
worker loss, delayed recovery, attempt exhaustion, stale writes, resource
fit, cancellation, cache invalidation, migration checksum tampering and
audit permissions were exercised. A saved report remained partial. Separate
CLI processes exported a dashboard and restored a dump into a second
database with byte-identical snapshot and audit records. No throughput or
production recovery target is inferred.

`go test -count=1 ./...` passed 50 packages with tests. `make lint`,
`CGO_ENABLED=0 make build`, `go mod verify`, 10 Python tests, private history
Gitleaks, binary govulncheck v1.11.0 (December 11 database) and pinned
feed staging with parent checks passed. The platform binary alone links
lib/pq. No live scanner or Clair service is part of this test. Remaining
work includes authenticated database network acceptance, active console
storage, periodic reassessment, capacity and disruption tests, external
audit retention, recovery objectives and restricted orchestrator installs.


### Managed workstation login and integration evidence · December 14

At 7ded15c14c55bebd8c0aee0685265ed8f1787e6b, `make lint` and
`go test -race -count=1 ./internal/console ./cmd/krino` passed.
TestDeviceGrant used a temporary TLS issuer and real loopback Krino
service with client authentication. It exercised a pending grant, ID
token nonce, certificate-bound access, exact report digest, previous nonce,
cancellation, redirect, oversized response and foreign verification URI.
No token was persisted. Required reviewer for ASVS V6/V9/V10 is the
identity administrator. Enterprise provider compatibility, native SAML,
physical card testing, browser session review and independent security
testing remain open. No latency or production acceptance claim.

| PR | Merged commit | Successful PR Validation / Worker isolation |
|---|---|---|
| #40 | aa6933d34e0ee86d75efb035dc2dbebfa4cfa4b8 | 49207286733 / 49207286841 |
| #41 | eb38a2bf66a6bf53dd4a59a53fc22a9baab0ca3f | 49207601459 / 49207601391 |
| #42 | ee14826c31923c5a65105007085c46c3296db95e | 49208156132 / 49208156136 |

Manual Podman skipped. After a pending validation blocked #40, confirmed
main Validation 49208014923 and Worker isolation 49208014886 passed on
a28763b3a0acd31f67a878148df12b990f0401ae. Locally integrated #40 with
that revision at 5f8b69dcba62aa4404187b6e6d2cd0bf7512b842 and passed
`scripts/test_platform.sh docker benchmark` before merge.

### Database review and recovery

PR #25 merged at `d7c441d4e1870815fee69c62802f91f4139cdbde`. Validation
49175875511 and Worker isolation 49175875521 passed. The manual rootless
Podman job was skipped. The earlier database entry describes schema 2.

Tested `bdac2b48879b50d98482b0a306b10c7c01dfe1e9` with
`scripts/test_platform.sh` on disposable PostgreSQL 17.12. The authenticated
console used the original saved reports and enforced actor roles. A second
console could not commit a stale request. Approval persisted across restart
and pg_restore. A closed database blocked readiness and dashboard reads.
Cross-tenant access, incorrect SCRAM credentials and a mismatched TLS name
were rejected. Database tests took 35.58 s including intentional lease
expiry. The two-console test took 1.41 s under race instrumentation.
These are test durations only.

`make lint`, `go test -count=1 ./...` (50 packages with tests),
`go test -count=1 -race ./internal/console ./internal/platform` and
binary govulncheck v1.11.0 with December 11 data passed. Managed database
failover, an external PKI, independent audit retention, multi-node load
and human review of recovery and authorization controls remain open.

### Private platform deployment

PR #25 main checks 49176728815 and 49176728951 passed. PR #26 merged at
`43df2730c54315305d1e0119c075c2dda4120ba2` after Validation 49176799757
and Worker isolation 49176799745 passed. Manual Podman jobs were skipped.

- Tested `f5dfa500737627abd8a8dbbaec5a7e6cb48670be` using
  `scripts/test_platform.sh docker`. Two builds matched byte for byte.
  OCI manifest `sha256:e01f8539edd1b87241cb49699d8be476c1d7918d94a0f87fd8142b675346ead7`.
  Docker 29.9.2 ran the worker under a non-root UID, 0.5 CPU, 512 MiB,
  read-only root, no capabilities and no network. PostgreSQL used a private
  mounted test socket. Role mismatch failed, incomplete input remained
  partial and mTLS decisions survived restore. The database test took
  36.08 s including lease expiry. No live workload benchmark was run.
- Tested `7a188ec0d00df32e6b3791d55f66b77807bd8ba9` via
  `make lint`, `go test -count=1 ./...` (51 packages with tests),
  `go test -race -count=1 ./cmd/krino-platform ./deploy`, 11 Python
  tests and binary govulncheck (December 11 database). Verified the actual
  bundle offline with a disposable Ed25519 key. Changed artifacts failed
  unit verification. No signing identity, publication or release is implied.
- Both Kustomize outputs passed TestPlatformDeployment locally. Helm build
  stopped locally due to space pressure. Require pinned CI rendering and
  parity checks. Podman script syntax checked only. External administrator
  gates include restricted admission, tenant Secrets, network enforcement,
  PKI, worker and console readiness, persistence, recovery and upgrade
  drills. Helm and Kustomize cover assessment services with external
  PostgreSQL. All live scanner and independent assurance gates remain open.

PR #27 merged at `626d869046c1e4b27d8bacddda72dc860e6eac5b`.
Validation 49177815806 passed, including the pinned Helm renderer,
Kustomize parity for both targets and Docker worker recovery. Worker
isolation 49177815748 passed with manual Podman skipped.

### Signed reassessment intake

PR #26 main checks 49177720244 and 49177720252 passed. Manual Podman
acceptance was skipped. Tested `3eba6df832461a44c381e6b9838b2c4e3247f384`
with `scripts/test_platform.sh docker` on disposable PostgreSQL 17.12.
Migrated existing unprivileged logins from schema 3, refused a downgrade,
proved duplicate suppression and verified a fresh signed result again
after pg_restore. Rejected policy rollback, replay, wrong feed, invalid
signature, overdue input, missing declared coverage and cross-tenant reads.
The explicit failed engine stayed partial. Database race test duration
was 36.20 s including deliberate lease loss. No live scan occurred.

`make lint`, `go test -count=1 ./...` (51 packages with tests) and
`go test -count=1 -race ./cmd/krino-platform ./internal/platform ./pkg/report`
passed. `systemd-analyze --user verify` passed with temporary copies pointing
to the local binary. No system timer was installed. Pinned archive staging
with `scripts/feed_lock.py stage ... --check-parent` passed on December 13.
Trivy expiry remains December 14 at 13:00:50 UTC. Require continuing approved
refreshes, trusted producer operations, clock and key management, scheduler
acceptance, independent audit retention and recovery under realistic load.

PR #27 main checks 49178515898 and 49178515916 passed. PR #28 merged
at `ddddf47cd386381fac4afca5d6519953884fc658` after Validation
49178571824 and Worker isolation 49178571802 passed. The manual Podman
job was skipped.

### Two-tenant assessment load · December 14

`scripts/test_platform.sh local benchmark` passed at
567eb73f8203d3e8b1cd579b297382369e959bfa with PostgreSQL 17 and two
concurrent worker processes, four queued jobs per tenant per row.
The first attempt lacked a second worker configuration. Added it and
preserved primary failures on cleanup. Both tenant queues survived the
controlled fast restart (0.4385 seconds through TLS readiness). Expired
SCRAM credentials, offline readiness and foreign report access were denied.
All 32 jobs stayed partial with one claim each and exact inventory counts.

| Assets per job | Jobs/s | Queue p95 ms blue / green | Worker CPU s | Sampled peak RSS KiB | Database growth bytes | Dashboard ms |
|---|---:|---:|---:|---:|---:|---:|
| 2 incl. restart | 200.50 | 621.13 / 607.27 | 0.0205 | 24008 | 49152 | 11.96 |
| 16 | 157.53 | 115.57 / 100.50 | 0.0479 | 30536 | 245760 | 16.76 |
| 64 | 75.43 | 131.82 / 115.26 | 0.1258 | 33792 | 491520 | 26.46 |
| 256 | 27.15 | 241.61 / 230.43 | 0.4528 | 43876 | 1818624 | 53.10 |

Timing spans worker start to final log. CPU includes drain, summed worker
RSS sampled every ~5 ms may double-count shared pages or miss peaks.
Queue latency uses database creation and running audit timestamps,
including preload. Storage uses pg_database_size, excluding WAL.
Dashboard is one fresh CLI request. Small local samples with synthetic
saved reports cannot establish capacity, live scanner accuracy, outage
availability or production recovery objectives. Operations must repeat
under sustained load with database CPU, I/O and network telemetry.

### Retention and recovery checkpoints

Tested `173f1714deb01b95578cf78523b6d4019d4901f0` using
`scripts/test_platform.sh docker`. Interactive audit returns at most 256
rows, so comparing only its first page could miss damage. Full export
traversed 525 added events in one tenant, excluded a second tenant,
preserved the prior prefix, refused overwrite and matched the restored
archive byte for byte. Editing line 400 failed offline verification.
Changing the last event in the disposable restored database prevented a
new export. A bad prior remediation checkpoint also failed. The database
test took 37.66 s with deliberate worker loss. These regression results do
not establish throughput or recovery guarantees.

`make lint`, `go test -count=1 ./...` (51 packages with tests),
`go test -count=1 -race ./cmd/krino-platform ./internal/platform ./internal/console`
and a private Gitleaks history scan passed. Local
`go test ./internal/platform -run '^$' -fuzz '^FuzzArchive$' -fuzztime 15s -parallel 2`
passed 53,864 executions. No findings were suppressed. See the
[checkpoint procedure](platform-storage.md#audit-and-review-checkpoints).
The administrator must quiesce writers, segregate anchors, encrypt exports
and validate immutable storage, scale limits, retention periods and recovery
objectives. No external sink or automatic data deletion is enabled.

On December 13 the local user lacked subordinate UID and GID ranges,
a writable delegated cgroup and Podman. Require a configured rootless host
with those resources and tested egress enforcement. Kubernetes and OpenShift
require administrator-provided environments, restricted admission, approved
image digests, private database credentials and policy enforcement.

The benchmark run at `64d33bd546270cf27debb62c9df23ae9ac8358ae`
stopped before measurement when the restored stream comparison differed
at byte 97, the start of status. The one-minute fixture deadline could
pass during recovery. `ceac59ef80f875ce86f1583f91f5e493deeff5c3`
uses a one-hour interval for that fixture. The separate overdue rejection,
production validity checks and full restore comparison are unchanged.

`scripts/test_platform.sh docker benchmark` passed on the corrected
revision with PostgreSQL 17.12, Docker 29.9.2, Go 1.27.5 and a two-CPU
host quota. Four host-process batches each consumed 48 prequeued saved
6,514-byte results with reuse disabled. Every job remained partial.

| Workers | Jobs by worker | Elapsed seconds | Worker CPU seconds | Sampled peak summed RSS KiB |
|---|---|---:|---:|---:|
| 1 | 48 | 0.5303 | 0.2195 | 16208 |
| 2 | 27 + 21 | 0.3061 | 0.2303 | 29000 |
| 2 | 24 + 24 | 0.2939 | 0.1602 | 29848 |
| 1 | 48 | 0.3467 | 0.1560 | 15928 |

Elapsed time covers process startup through the last result log. CPU
includes drain. RSS samples exclude the database and can double count
shared pages. Two samples per mode cannot determine an optimal worker
count. This measures queue processing only. Real scanner accuracy, CPU,
aggregate memory, disk, network and cold and warm comparisons remain open.

Packaged service acceptance on private Docker 29.9.2 at
`7c11bc451f070e6f30fd41685252c0378e91adbb` passed using disposable
test certificates, a local peer-auth database socket and an isolated
network namespace. The init process staged owner-only credentials. A
separate HTTPS client checked two successive non-root console containers
for mTLS readiness, health, metrics, original approval history, dashboard,
JSON and Excel downloads. Anonymous clients and unauthorized viewer and
monitor operations were denied. This drill now runs at the end of
`scripts/test_platform.sh docker`. Cluster Secret projections, remote
managed PostgreSQL and Podman still need authorized infrastructure.

### Feed maintenance · December 14 at 04:06 UTC

05d1091f9dbfb686478a71ddddea912e5b2d7234 updates Trivy to the December 14
01:16:37 UTC snapshot. Grype remains at December 13 06:22:24 UTC.
`python3 -B scripts/feed_lock.py propose /tmp/krino11/archives` matched
the upstream Trivy descriptor with the mirror, verified archive bytes and
metadata and checked the active Grype listing. Reviewed the five-field diff.
`python3 -B scripts/feed_lock.py stage /tmp/krino11/archives --check-parent`,
`python3 -B -m unittest discover -s scripts -p 'test_*feed*.py'` (eight tests)
and `go test -race -count=1 ./internal/advisoryfixture` passed.
Preserve independent approval, signed distribution and expiry checks.
The private fixed-metadata job requires hosted scratch storage. It cannot
establish live container scanning, accuracy or offline production acceptance.

### Disconnected feed handoff · December 14

PR #29 merged at `08317716fd5534dbd6e54d1e28f0469dce24af08`.
Validation 49179991343 and Worker isolation 49179991299 passed. Main
runs 49180830906 and 49180831008 passed. Manual Podman was skipped.

Tested `860369738f368242ea4302565a8fa106ae181f6a`. The existing
`scripts/feed_lock.py propose` verified Trivy publisher and mirror
agreement, a newer archive and metadata. The Grype pin was unchanged.
Local `scripts/feed_lock.py stage ... --check-parent` and
`scripts/test_feed_handoff.sh` on the actual pair passed. A disposable
Ed25519 key signed the test manifest. The activated directory occupied
375,420,506 apparent bytes including its directory entry. No scan
performance inference is intended. All 13 tests in
`python3 -B -m unittest discover -s scripts` passed, including bad
signatures, changed data, interrupted transfer, links and rollback.
Production signing, key rotation, independent offline site recovery,
legal clearance and live scanner integration remain open.

### Operator scheduling · December 14

Implementation b5ad11db13c274c37804fa5244a85c158d6835c6 passed
`make lint` and `go test -count=1 -race ./pkg/operator ./pkg/kubeclient ./pkg/report ./deploy`.
The loopback TLS API exercised a lost status patch, reuse of the signed
slot, suspension, expiry and generation changes. No performance or
live cluster claim. Cluster administrators still need to verify the
optional role, timer, transfer, renewal and failure alarms on both
supported distributions. Full engine execution remains open.
`python3 -B scripts/feed_lock.py stage /tmp/krino11/archives --check-parent`
verified the pinned local archives at 03:35 UTC.

### Operator inventory and tenant intake · December 14

PR #30 merged at `9adf467fdd6d5813359b66816725b93d89a633dd`.
Validation 49188915113, Worker isolation 49188915133 and Offline advisory
regression 49188915110 passed. Manual Podman and scheduled pin review
did not run. The first advisory run stopped between container build and
database import. `07706edb2831513802f5de39974efa022a3bb71b` reclaims
disposable build copies before the unchanged 8 GiB check. The successful
run recorded 9,170,116,608 bytes free. This still tests fixed metadata only.

Tested `393bce4a322183cadae0d36596e8bc7450a435ec`. The namespace
operator can sign a bounded selection for an independently pinned
cluster, namespace, Scan UID, generation, application and key. The
PostgreSQL worker and authenticated current view retain every coverage
gap. Runtime image IDs do not establish registry manifest identity.
The operator needs no database, registry or new Kubernetes permission.

Local `make lint`, `go test -count=1 ./...` (51 packages passed),
`go test -race -count=1 ./pkg/operator ./pkg/report` and
`scripts/test_platform.sh docker` passed. A TLS Kubernetes fixture
selected one pod from two with overlapping selectors. The test exercised
private output, omitted credentials, expired evidence, altered scope,
duplicate status and false scanner completion. PostgreSQL 17.12 exercised
renewal, duplicate suppression, partial worker output, four gaps, inventory
and denial across tenants. The operator database test took 0.16 seconds
in this run under race instrumentation. This is functional evidence only.
Docker recovery, audit archive integrity and console restart checks passed.

Open work includes administrator-approved in-cluster key staging, isolated
transfer, restricted admission, clock synchronization, cancellation and
load tests on live clusters, ScanSchedule and runtime collection. The
producer can misreport its own observations. No independent coverage,
live scanning or performance acceptance is implied.

PR #32 merged at `6e9da7fadfb705a53466abd81520d8de04245512`
after Validation 49190460072 and Worker isolation 49190460014 passed.
The manual Podman job was skipped.

### Certificate eligibility · December 14

At c9e98a441fc61a27b3ee68a927b6ebefbb030e4d, `make lint` and
`go test -race -count=3 ./internal/console ./cmd/krino-platform` passed.
TestPolicyBoundTLS served a synthetic certificate over loopback TLS and
denied missing policy and revoked clients. Startup rejected missing CRL
and anyPolicy. The PKI owner must validate reader middleware, card policy,
binding, PIN, real trust chains, removal and revocation. No smart card
hardware, interactive IdP or performance claim.

The local integration tree 01d08a04746d249da09a47f0a07ae73079803bae
combined #38–43 before this certificate change. `make lint`,
`go test -count=1 -race -p 2 ./...`, `scripts/test_platform.sh docker benchmark`
and `scripts/test_private_bundle.sh` passed. At 256 synthetic assets per
job, two tenant workers processed 28.94 jobs/s with 0.3811 s worker CPU,
43,036 KiB sampled summed worker RSS, 1,794,048 bytes database growth,
queue p95 340.11 / 306.57 ms and one dashboard request in 62.96 ms.
These are local saved-result timings only.

### Signed current assessment service · December 14

PR #30 main runs 49189983083, 49189983136 and 49189983148 passed.
PR #31 merged at `ac4c83bef789a513154fda270e4b4173f38c4b3c`
after Validation 49190079252 and Worker isolation 49190079239 passed.
Manual Podman skipped.

Tested `b528035fe212c33fbaa39096c897105fe4404ca0`. A reader-only
console resolves one tenant stream from administrator-provided trust
material. On every read it checks signature, coverage, currency and
database membership. Fixed reviews remain on their own login. An export
of an older view cannot silently return a newer assessment.

Local `make lint`, `go test -count=1 ./...`, `go test -race -count=1
./cmd/krino-platform ./internal/console ./internal/platform`,
`node --check internal/console/app.js` and `scripts/test_platform.sh docker`
passed. TestCurrentConsole took 0.35 seconds with PostgreSQL 17.12 and
loopback mTLS. It verified refusal of unauthorized tenants, roles, writes
and history, 503 while a renewal waited, 409 for a superseded export and
one explicit failed scanner in the replacement. Stream readiness denied a
manager login and a missing capture. Recovery rechecked the signature.
Docker tested the fixed review console and worker. Stream TLS was tested
on the host. No performance or live cluster acceptance is inferred.

Rendered the fixed and stream variants for Kubernetes and OpenShift
with `scripts/render_platform.sh`. Local `TestPlatformDeployment` passed
for Kustomize. The test compares every field outside the separate Secret,
staging profile, console arguments and signed readiness command. Pinned
Helm parity runs in private CI. Require live restricted admission, private
Secret projection, PKI, enforced policy, trust rotation and load tests.


### Offline recovery verification · December 14

PR #31 main Worker isolation 49191138474 passed. Validation 49191138414
was cancelled on the shared main concurrency group. The subsequent
main revision including #31 and #32 passed Validation 49191397633 and
Worker isolation 49191397761. PR #33 merged at
`ea9ad54c1dabee00bd152f0b1b56c0a179ef5138` after Validation
49191523012 and Worker isolation 49191523002 passed, including pinned
Helm parity with Kustomize. Manual Podman remained skipped.

Tested `66a38c9a7fdef147eb55019a0a1c5a5592af681e` via
`make lint`, `go test -count=1 -race ./internal/platform ./cmd/krino-platform`
and `scripts/test_platform.sh docker`. All passed. Before restoring a
PostgreSQL 17.12 custom dump to an isolated second database, the test
verified an independently pinned manifest revision and disposable Ed25519
signature, dump hash, tenant audit checkpoint and full archive. Rejected
modified dump contents, alternate signer, wrong revision, symlinks,
exposed files and tenant mismatch. Restored reviews, signed evidence and
audit history were rechecked. The CLI never runs a restore itself.

Require separately authorized signing and recovery records, protected
immutable storage, encryption, isolated database administration, independent
rollback testing and measured recovery objectives at operational scale.
The test signer and small local database do not establish those controls.

## Private packaging and combined validation · December 14

PR #34 merged at `bd112b3da20f064d9f53d2a8e9db49879e2c4105`.
Validation 49191858660 and Worker isolation 49191858659 passed. Manual
Podman skipped.

Tested `552c25d1ccec81383296896b81301fb0dde88b12` with
`scripts/test_private_bundle.sh` using Go 1.27.5, Python 3.12.14,
zlib 1.3.2 and OpenSSL 3.5.7. Two builds matched byte for byte.
Package SHA-256 for this revision was
`281b2b7ba78d53086fd1f0f6a5b5f8f890a52bb3edfd8a24924c4b24197db6ba`.
All internal hashes matched. Offline verification accepted the disposable
test key and rejected a different revision and an altered archive.
No production signature, registry publication or license approval occurred.

A local integration tree with PR #33 and the heads of #34, #35 and #36
had Git tree ID `f765d5a5d73bc2e8acf780479e985d608cfbd44e`.
`make lint`, `go test -count=1 ./...` (51 packages passed) and
`scripts/test_platform.sh docker benchmark` passed. The last command
exercised the PostgreSQL restore, Docker restrictions, mTLS, signed
renewals and four batches of 48 saved assessments at 6,514 bytes each.

| Workers | Jobs per worker | Elapsed seconds | Worker CPU seconds | Peak sampled summed RSS KiB |
|---|---|---:|---:|---:|
| 1 | 48 | 0.5885 | 0.1998 | 15956 |
| 2 | 25 + 23 | 0.4953 | 0.2210 | 29776 |
| 2 | 20 + 28 | 0.3484 | 0.1729 | 30196 |
| 1 | 48 | 0.7198 | 0.2877 | 16568 |

RSS excludes PostgreSQL and may double-count shared pages. Two runs
per mode cannot establish an optimal worker count. No live scanner,
detection accuracy or production scalability conclusion follows.

The local host still lacks Podman, subordinate UID/GID mappings and
writable cgroup delegation. Kubernetes and OpenShift clients and approved
clusters are unavailable. The private package excludes external services,
credentials, feeds and scanners. Independent offline installation, approved
signing, registry identity, legal review and external acceptance remain open.

PR #35 merged at `8d15359f65596c2307b06db2e4d17eaa1c579bd2`.
Validation 49192229325 and Worker isolation 49192229285 passed.
The main Worker isolation runs for #33 and #34 passed. The shared
main validation group cancelled superseded runs 49192471844 and
49192925807. These were not failed-test waivers or successful reruns.

At `847cb1ccde79e8135c9a84acef07299dc34d9628`, the builder also
checked both staged provenance statements against their binaries and
SBOMs before and after packaging. All 13 tests from
`python3 -B -m unittest discover -s scripts` passed.
`scripts/test_private_bundle.sh` passed again, including rejection of
an unrelated signer. The two copies at this revision shared SHA-256
`8963f623da228c0e69cefc9bd18a95a85c010c67b84412b58b559408cacec269`.
Each new source revision changes the build identity and expected digest.

Tested `0367b330f65702917df2744f7116e57f807e91bb` with
`go test ./pkg/report -run '^$' -fuzz '^FuzzModelProvenance$' -fuzztime 15s -parallel 2`
and the same command targeting `^FuzzPackageExport$`. Both passed.
The first exercised outer envelopes and disposable valid signatures over
mutated statements (40,719 executions). The second used 83,015 generated
inputs with matching transport digests. These are bounded parser tests,
not independent red team testing. Local Gitleaks 8.28.0 with default
rules, allow comments disabled and an empty ignore file reported no
leaks across the 138 commits reachable from 847cb1c and feb8b3c.

PR #36 merged at `b806b0bab552b09525bf2a527945c44aeaf4bff3`
after Validation 49192646511 and Worker isolation 49192646442 passed.
Manual Podman was skipped. `git diff --exit-code --stat` against the
combined test checkout returned zero. The merged Git tree ID matched
`f765d5a5d73bc2e8acf780479e985d608cfbd44e` exactly. This confirms the
source inputs for the combined measurements, not the identity of binaries
built with a different commit revision.

### Private evaluation and security verification · December 14

See the [administrator acceptance guide](administrator-acceptance.md).
Implementation 670816c200836fe5669abe5137faba62c7f881eb passed
`make lint`, `CGO_ENABLED=0 make build`, `go test -race -count=1 ./cmd/krino-platform`,
`python3 -B -m unittest discover -s scripts` (16 tests) and
`scripts/test_private_bundle.sh`. Two local builds produced ZIP SHA-256
`a1fc0e037d7c1da0afb24ae4d43fd6d02977241cdf4a9e42ec6bb25e62a2e71d`.
Staging verified a disposable signature and 80 files. Rejected wrong
revision and key, mutation and overwrite. Init retry could leave optional
credential files behind. TestStage verifies cleanup before restaging.
No release key, live smart card, external environment or commercial content
was used. No production signature or performance threshold is implied.

The following entries extend ASSURE. A and API refer to OWASP Top 10:2025
and API Top 10:2023 respectively. V refers to ASVS 5.0 chapters. Results
are scoped regression evidence, not an independent verification. Reviewers
are required roles awaiting assignment. The assessor must still determine
applicability and record exceptions for each individual ASVS requirement.
Historical test names below refer to the implementation evidence in this
file. T1 through T6 and the threat model remain in force.

| Controls | Implementation and test | Internal result | Remaining limitation | Responsible reviewer |
|---|---|---|---|---|
| A01, API1/3/5, V4/V8, CWE-639/862 | Login-bound PostgreSQL RLS, closed role operations, TestPostgres and TestDatabaseConsole | Passed cross-login and viewer denials | Independent object and field authorization review | Tenant security lead |
| A02, API8, V13, CWE-16 | Restricted Pod templates, TestPlatformDeployment, TestStage and test_acceptance | Local projection and synthetic pod checks passed | Effective SCC, CNI enforcement, credential rotation in cluster | Cluster administrator |
| A03, SSDF PW.4/PS.2, SLSA build provenance | Locked modules, dependency_checks.sh, linked CycloneDX and test_private_bundle.sh | Hosted dependency gate passed for #39, disposable signature tests passed | Container and toolchain review, release identity, independent rebuild and distribution rights | Supply chain owner and counsel |
| A04, V11/V12, CWE-295 | TLS SAN and SCRAM checks in test_platform.sh, TestRevocationPolicy | Wrong SAN, password and stale issuer evidence rejected | Enterprise trust chain, revocation availability, key storage | PKI administrator |
| A05, API10, V1/V5, CWE-79/89/611 | Bound SQL parameters, TestReviewOrderAndEscaping, TestXMLBoundaries and FuzzXML | Escaping and XML component tests passed | Independent database query audit and browser testing | Application security engineer |
| A06, API6, V2/V15, SSDF PW.1/PW.2 | Approval state machine, TestLifecycle, threat-model.md | Internal separation tests passed | Abuse analysis, real execution and rollback | Change authority |
| A07, API2, V6/V7/V9/V10, CWE-287 | Mutual TLS and certificate-bound access tokens, TestTokenScope, TestFederatedTLS | Token scope and key binding passed | Interactive OIDC and SAML, hardware-backed identity, enterprise sessions | Identity administrator |
| A08, API10, V5/V14, CWE-345 | Signed inventory, review checkpoints and audit recovery, TestIndependentFalcoEvidence and test_platform.sh | Altered count, dump, issuer and audit evidence rejected | Independent retention and offline key custody | Audit custodian |
| A09, V16, CWE-532 | Redacted logs and monitor-only metrics, TestConsoleTLS | Local access controls passed | SIEM delivery, alert routing and retention | Operations security lead |
| A10, API4, V4/V15, CWE-400 | Queue and decoder budgets, TestPostgres, FuzzPackageExport, measure_tenants.py | Interrupted lease, restart and input limits exercised | Long-duration resource and outage tests | Reliability engineer |
| API7, V4/V12, CWE-918 | Fixed API destination, redirect rejection, inert XML and model projections, kubeclient tests and TestModelTrustBoundaries | Component tests passed | Independent egress and URL policy assessment | Network security lead |
| API9, SSDF PO.4/PW.7/PW.8 | Explicit console routes, TestConsoleTLS, go vet, race and parser fuzz workflows | Internal checks passed for #39 | API inventory reconciliation, authenticated DAST, independent penetration test | QA and independent assessor |
| SSDF PS.1/PS.3/RV.1–3 | Private builds, pinned advisory archives, release evidence and review checkpoints | Private evidence retained for evaluation | Release archive custody, incident response and defect closure exercises | Release manager |

## Private evaluation integration from 0d19f2d3773784f73ecc7e06f1e1ac74eb2a67be

This section updates the existing gates. Earlier observations are historical.
See the [single administrator handoff](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates).
An unsigned evaluation build may be reproduced for internal review only.
Use the package verification record for the final revision, merge identities,
exact file digests and post-merge workflows.

| Parent | Implementation and evidence | Limit or required decision |
|---|---|---|
| ENGINE, JOBS, REPORT | PR #48 merged 1b0795105d16fe2bf7bece1b9dadfc2d4cb57c9a. Private workflows 49216195404, 49216195278, 49216195223 passed. TestOfflinePair/inert-oci in job 151407101464 used isolated Trivy 0.77.0, Grype 0.122.1 and native matching on two digest-pinned, non-executable scratch archives. Each reported one observation for 1.2.5 and zero for 1.2.6. The report retained a single CVE instance, three sources, shared lineage, conflicting proposals and one missing engine. | Limited to fixed inputs in private CI. Clair unavailable. The substituted package declarations contain no executable package code. No general scanner endpoint, live registry acceptance, false-positive rate or recall claim. |
| BENCH, FEEDS | Same run recorded concurrent wall/CPU 2.124553/2.218305 s and 2.115499/2.220991 s. Feed metadata checked against both pinned databases. Trivy deadline 2026-12-15 01:16:37 UTC. | The CI container peak of 148000768 bytes includes the metadata exercises. No isolated per-image peak, cold/warm image comparison or independent ground truth. Review refresh candidates before activation. |
| API, ACCESS, OPS | PR #49 merged 6e1ca84534a2d4b88a1f998c22e1f750b95a40da after 49216735968 and 49216735881. At 7717138, `go test -race -count=1 ./internal/console` and `scripts/test_platform.sh docker` passed. Live isolated console rejected ambiguous origins, duplicate fetch headers, GET bodies, tenant query, extraneous bearer, forged approver identity and retired monitor certificate. Corrected splice test expectation. Dirty checkout stopped build as intended. Clean worktree rerun passed. | Broker signs the verified upstream context. No native SAML service provider, browser session, hardware or live IdP result. Monitor rules require promtool review and actual alert routing. |
| VERIFY, ACTION | PR #50 merged 892974c2f774ad3556b5f4a450c2fa504c9eb163 after 49216814354 and 49216814301. TestExerciseRollback and TestCandidateEvidence passed twice under race detection at 676af2b. TLS lab client rejected wrong permits, refused denied reservations and attempted restore and readback on failure, cancellation and lost response. Wrong state returned an explicit recovery failure. | A fixture served the isolated runner contract. Real runner, durable single-use enforcement, watchdog, workload tests, production change authority and independent closure outstanding. |
| SUPPLY, DEPLOY | Tested f44294a, `scripts/test_private_bundle.sh`. Fixed initial argument parser indentation before retest. Two builds, signed staging, offline activation, reactivation and tamper rejection passed with disposable keys. Installer and linked inventories included. The new admission checks reject zero budgets, invalid UIDs, injected environment and writable credentials. | Exercise upgrade and rollback with independent signed revisions, actual SCC, egress and mounted credentials. Production signing, legal review and complete air-gap dependencies blocked. |
| DATA, OPS, BENCH | Tested `scripts/test_platform.sh local sustained` at d77ba6c and 573c78a. Two TLS workers, two tenants, 30 waves, 240 partial jobs, 128 assets each. Fixed polling took 69.5687 s, 3.45 jobs/s, queue p95 2061.93/2006.82 ms. Bounded idle backoff took 10.9496 s, 21.92 jobs/s, p95 218.59/199.49 ms. Worker CPU 6.4709 s, peak sampled summed RSS 42116 KiB, database growth 28303360 bytes, WAL 33578240 bytes, active 6489.944 ms, zero deadlocks, namespace loopback RX 143270373 bytes and one dashboard 28.35 ms. Separate batch of 16 jobs at 512 assets each took 0.8765 s. | Local short run includes submission between waves and idle waits. RSS excludes PostgreSQL. Loopback includes both directions and may include unrelated traffic. Never use these as scanner performance or a production SLA. Repeat on reserved hosts over the agreed soak window. |
| INFRA, INPUT, SUPPLY | At a862c0b, `scripts/check_packages.py` passed projected guest status, pending updates and escaping symlink checks. `scripts/check_inventory.py` compared the previous actual evaluation OCI layer with its independent CycloneDX inventory. Wrong manifest rejected. Race tests passed for pkg/collect, pkg/report, cmd/krino and internal/advisoryfixture. | Local Linux capture and bounded single-layer inventory only. External Windows, hypervisor and offline disk chain remain open. |

### ASVS applicability and evidence index

Source [OWASP ASVS 5.0.0 English requirement IDs](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv),
release CSV blob `184cf3b04a8fe1809dbed8b6e73be7a6fbaf8689`. ID ranges
are inclusive. Each ID inherits its row's reviewer and open decision.
Only specifically tested behaviors below and in ASSURE have internal
evidence. Untested aspects remain open, including controls delegated to
an identity provider. No ASVS assurance level is assigned.

| Requirement IDs | Related implementation and internal check | Outstanding assessment | Reviewer |
|---|---|---|---|
| V1.1.1–V1.1.2, V1.2.1–V1.2.10, V1.3.1–V1.3.12 | Bound SQL, escaping and XML handling. TestReviewOrderAndEscaping and TestXMLBoundaries passed | Inspect each context, query and downstream export | Application security |
| V1.4.1–V1.4.3, V1.5.1–V1.5.3 | Go memory safety, bounded JSON and inert model projection. FuzzXML and check_model.py passed | Unsafe code and all external parsers | Security engineering |
| V2.1.1–V2.1.3, V2.2.1–V2.2.3, V2.3.1–V2.3.5 | Explicit order and review transitions. TestLifecycle and TestExerciseRollback passed | Independent business process and abuse review | Change authority |
| V2.4.1–V2.4.2 | Request slots and queue budgets. TestPostgres passed | Long-duration abuse and rate control tests | Reliability |
| V3.1.1, V3.2.1–V3.2.3, V3.4.1–V3.4.8, V3.5.1–V3.5.8, V3.6.1, V3.7.1–V3.7.5 | Console response policy and method guards. TestConsoleTLS and live console_probe passed | Browser matrix, HSTS applicability to loopback, CSP reporting and external assets | Web security |
| V3.3.1–V3.3.5 | No local cookie-based session. No cookie verification | Inventory cookies and site policies at broker | Identity administrator |
| V4.1.1–V4.1.5, V4.2.1–V4.2.5 | Fixed routes, no proxy identity and GET body rejection. console_probe passed | Independent intermediary and protocol review | API security |
| V4.3.1–V4.3.2, V4.4.1–V4.4.4, V17.1.1–V17.1.2, V17.2.1–V17.2.8, V17.3.1–V17.3.2 | No GraphQL, WebSocket or WebRTC service in this evaluation. Untested | Confirm exclusion across ingress and integrations | Architecture review |
| V5.1.1, V5.2.1–V5.2.6, V5.3.1–V5.3.3, V5.4.1–V5.4.3 | Private staging, bounded archives and download roles. FuzzArchive, test_private_bundle.sh and TestConsoleTLS passed | Content inspection, egress and storage controls | Data custodian |
| V6.1.1–V6.1.3, V6.2.1–V6.2.12, V6.3.1–V6.3.8, V6.4.1–V6.4.6 | Certificate enrollment and SCRAM. Isolated rotation and expiry passed | IdP credential policy, reset, enrollment and revocation | Identity administrator |
| V6.5.1–V6.5.8, V6.6.1–V6.6.4, V6.7.1–V6.7.2, V6.8.1–V6.8.4 | Mutual TLS and broker binding. TestBrokerBoundaries and TestBrokerGrant passed | Upstream assertion replay, factor lifecycle, real card and IdP | PKI administrator |
| V7.1.1–V7.1.3, V7.2.1–V7.2.4, V7.3.1–V7.3.2, V7.4.1–V7.4.5, V7.5.1–V7.5.3, V7.6.1–V7.6.2 | Short token windows and connection-level rechecks. TestTokenScope passed | Issuer session creation, termination, user visibility and reauthentication | Identity administrator |
| V8.1.1–V8.1.4, V8.2.1–V8.2.4, V8.3.1–V8.3.3, V8.4.1–V8.4.2 | Server roles and database tenant isolation. TestDatabaseConsole and TestPostgres passed | Field-by-field review, grant changes and administrative isolation | Tenant security lead |
| V9.1.1–V9.1.3, V9.2.1–V9.2.4 | Pinned signing keys, issuer, audience and time checks. TestTokenScope passed | Independent key rotation and cross-audience trials | Cryptography reviewer |
| V10.1.1–V10.1.2, V10.2.1–V10.2.3, V10.3.1–V10.3.5, V10.5.1–V10.5.5 | Device client, nonce and certificate confirmation. TestDeviceGrant and TestFederatedTLS passed | Verify flow applicability, protected resource profiles and IdP logout | Identity assessor |
| V10.4.1–V10.4.16, V10.6.1–V10.6.2, V10.7.1–V10.7.3 | External authorization server, provider and consent. Untested | Independent broker configuration and consent lifecycle audit | IdP owner |
| V11.1.1–V11.1.4, V11.2.1–V11.2.5, V11.3.1–V11.3.5, V11.4.1–V11.4.4, V11.5.1–V11.5.2, V11.6.1–V11.6.2, V11.7.1–V11.7.2 | Authenticated evidence, hashes, random challenges. Cache and detached signature regressions passed | Key custody, algorithm inventory, randomness and in-use protection | Cryptography reviewer |
| V12.1.1–V12.1.5, V12.2.1–V12.2.2, V12.3.1–V12.3.5 | Peer and TLS validation in console and PostgreSQL. Wrong SAN and untrusted clients denied | Production endpoints, service encryption and revocation | Network security |
| V13.1.1–V13.1.4, V13.2.1–V13.2.6, V13.3.1–V13.3.4, V13.4.1–V13.4.7 | Private configuration, mounted credentials and generic errors. TestStage and rotation passed | Deployment permissions, lifecycle and error review | Platform security |
| V14.1.1–V14.1.2, V14.2.1–V14.2.8, V14.3.1–V14.3.3 | Restricted exports, no-store and private files. TestConsoleTLS passed | Retention, data classification and client caches | Data protection owner |
| V15.1.1–V15.1.5, V15.2.1–V15.2.5, V15.3.1–V15.3.7, V15.4.1–V15.4.4 | Threat model, linked module SBOM, race and dependency checks passed for scoped builds | Design signoff, third-party rights and independent concurrency review | Architecture and supply chain |
| V16.1.1, V16.2.1–V16.2.5, V16.3.1–V16.3.4, V16.4.1–V16.4.3, V16.5.1–V16.5.4 | Review events, redacted counters and audit recovery. Archive mutation rejected | Full auth event inventory, delivery, retention, alerting and error paths | Audit custodian |

### Security test evidence and unclosed exceptions

| OWASP 2025, API 2023, ASVS 5.0 and SSDF | Result and implementation | Pending decision and owner |
|---|---|---|
| A01, A07, API1/2/3/5, V8.2.1–V8.2.3, V8.4.1 | Authenticated Docker probe at 7717138 and TestConsoleTLS. Role checks, forbidden tenant query, no-store denial, retired monitor rejection and cross-tenant metrics isolation passed. | Independent role and field review by tenant security lead. |
| A02, A05, API8/10, V3.4.2–V3.4.6, V4.1.3, V4.1.4 | TestConsoleTLS and console_probe checked nosniff, referrer and frame restrictions, no CORS origin echo, unauthorized bearer and forwarded identity. Rendered job/stream templates checked for both targets with simulated ready status and OpenShift admission data. | Real origin and intermediary tests, restricted-v2 and CNI by web and cluster leads. |
| A04, A07, API2, V6.8.2–V6.8.4, V9.1.1–V9.2.4, V10.3.1–V10.3.5, V10.5.1 | TestBrokerBoundaries, TestBrokerGrant, TestTokenScope and TestDeviceGrant rejected modified context, token splicing, audience and nonce mismatch. | Only the signed broker context was exercised. Raw assertion signature, replay and card revocation require the IdP owner. |
| A06, A10, API4/6/7, V2.3, V12.3, V15.4 | TestExerciseRollback checked fixed loopback TLS destination, exact permit, invalid readback and bounded recovery. Two tenants exercised the same job queue at 2 to 512 assets per job. | Real runner, rollback during host loss, abuse limits and extended capacity tests by change authority and reliability lead. |
| A03, A08, API9, SSDF PO.4, PS.1–PS.3, PW.4, PW.7, PW.8 | Private CI module and secret checks, digest-bound inert image tests and independent linked inventory comparison. PR #51 merged 6fda053835d7fd5f3b80c78701dcb55ed6de7284 after workflows 49217235607 and 49217235579. Reproduced installation against the proposed merge tree a148497af851a0cde2003255fa11460a0f27bc0c. | No provenance level claim. Require independent verification, release signing service and legal approval by supply-chain owner. |
| A09, V16.3.1–V16.3.4, SSDF RV.1–RV.3 | At c464f24, TestConsoleTLS passed under race detection. Redacted success, rejection and denial events when event logging enabled. Authenticated denials counted only in the bound tenant. 1987190 passed 17 Python tests including coverage of all 17 external gate names. | TLS handshakes that never reach HTTP, SIEM delivery, alert routing, retention and incident exercises need operations review. |

Local combined rehearsal `24b2f6d9dbf2d69f2c0cc706923bbec38f0fe7c9`
included the changes from PRs #48–53. `go mod verify`, `make lint`,
`go test -race -count=1 -p 2 ./...`, `scripts/test_platform.sh docker sustained`
and `scripts/test_private_bundle.sh` passed. The authenticated lab rotated
a certificate, rejected an expired database credential and retired feed,
interrupted PostgreSQL, restored signed history and rejected changed
audit records. The two workers processed 240 partial jobs in 7.879 s with
30 waves. Measurements differ between hosts and runs. No service-level
commitment follows from this rehearsal.

PR #52 merged 6fabf6a3d36fb506649c0b4ba067f561ad50913f after workflows
49217500912 and 49217500855. The sustained test is opt-in.

At c464f24, Prometheus 3.5.1 promtool (upstream archive SHA-256
`cd6aea0ab214b05838470668dfcee7d01a7d91913509a227b00401ca872423f0`)
passed `check rules deploy/platform/monitoring/alerts.yml`. The companion
`test rules deploy/platform/monitoring/alerts.test.yml` passed seven firing
and seven resolution checks using local test series. No external delivery.
Temporary installer keys verified selection from a clean local build
c2ffb570bd2c925c28e26017dc0fcdb04ba698fd to
24b2f6d9dbf2d69f2c0cc706923bbec38f0fe7c9 and back. The staged inventory
verified on all three selections. This covers installed files only.
Database downgrade, site recovery and live service failover remain open.

### Native feed and local evidence integrity · 2026-12-14

At c52984ca95dd76bb4b0b81dd327b6a539b2cac8a native OSV content identity
covers the advisory bytes, ordered independently of ZIP metadata. Existing
ID-plus-date snapshots will change once. The cache recomputes hashes even
when size and mtime are unchanged. Future timestamps are ineligible for
reuse. Edited records require reassessment. Empty, invalid, duplicate-ID
or oversized advisory archives stop loading. Repository gzip input is
consumed to EOF with checksum verification and an identity derived from
the same stream. Local inventory reads require matching asset names and
private files. Remediation proposals no longer overwrite existing files.

* `go test -race -count=1 ./pkg/match ./pkg/reeval ./cmd/krino` and
  `make lint` passed. Fixtures cover changed timestamps and content,
  inconsistent archive metadata, corrupt gzip, private files and rollback
  after a proposal write collision. Added the matcher to private advisory
  regression triggers.
* `go test -run '^$' -bench '^BenchmarkDigestRecheck$' -benchtime=1s -count=3 ./pkg/match`
  passed with 14.132, 7.247 and 6.441 ms per 8 MiB local file on Linux
  amd64, concurrent CPU load varied. No end-to-end scan inference.
* The combined rehearsal of this change with ff1c32fbf46909a3e5135d4382675c3a0728ed1f
  (code tree before this note and workflow trigger, 6b48187833cc6c31c19ddd62b65edb6f31146223)
  still failed the extra Gosec v2.30.0 review. **87 open alerts** across
  176 files, no parser errors. G101 6, G104 29, G115 16, G204 3, G301 1,
  G304 29, G402 1 and G407 2. This supersedes the individual branch
  counts. File-access review includes the consolidated openFeed helper.
  No alert suppression added. Require independent security review.
* The limits are 1 GiB stored, 2 GiB expanded, 500,000 records and
  16 MiB per OSV advisory. Inventory files are limited to 64 MiB each.
  Use private storage with no shared writers. Verify current signed
  distributions separately. Digest identity alone cannot establish
  publisher authority or freshness. Validate production archive sizes,
  memory and full feed update recovery before release.

PR #53 merged c241caca52218696ee309b761aa58e99576c3d17 after workflows
49217760308, 49217759320 and 49217759337. Merge tree
79f68522ebb7662241dbf97156681af3b5ff0201 matched the combined rehearsal.

### Assurance corrections and remaining review · 2026-12-14

PR #54 merged be0beae21baf65d7a757e0aed2c04f70a28bf8ec after private
Validation 49219012130 and Worker isolation 49219012208 passed on
61148bf7897358459e96b41f12ebf441ebeadd92. The combined tree passed
`scripts/test_platform.sh docker sustained` (two tenants, 240 partial
jobs in 14.8257 s), `scripts/test_private_bundle.sh`, 17 Python tests,
shuffled race tests and lint. Manual rootless Podman was skipped.

At ffd8c6fc87540a1e6ada8078d630a5f3e97b56e3 the CLI validates integrations
before persisting bounded credentials to unique owner-private files. It
rejects plaintext credential settings, ambiguous registry checks and option
errors containing raw values. SQLite RPM records now have checked lengths
and bounded column counts. Invalid operator totals carry an explicit gap.
Console shutdown joins the shutdown goroutine on listener errors.

* `go test -race -count=1 ./pkg/integrate ./pkg/rpmdb ./cmd/krino ./pkg/operator ./internal/console`
  and `make lint` passed. The new
  `go test ./pkg/rpmdb -run '^$' -fuzz '^FuzzRecordColumns$' -fuzztime 20s -parallel 2`
  passed 484,900 executions on the same decoder. CI runs this target for 15 s.
* Additional static check **open**. Gosec v2.30.0 (Apache-2.0, development
  only, Go module h1:67aF6LHa7SAL6QEc4es857GrXTT50gUqmrl0XPhtDx0=),
  Go 1.27.5, `GOPROXY=off gosec -fmt=json -out=PRIVATE_PATH ./...`
  exited 1 before and after changes, 174 files, zero parser errors.
  Alerts fell from 122 to 101. G703 and G118 cleared. Remaining alerts
  include G101 (6), G104 (34), G115 (16), G204 (3), G301 (4), G304 (33),
  G306 (2), G402 (1) and G407 (2). No new suppressions.
  Some alerts involve reference examples and the standard library
  random-nonce AEAD API. Security engineering must independently review
  each path, bound, command, TLS exception and cryptography finding,
  record disposition or fixes and rerun before release. Passing repository
  checks do not clear this additional check. Keep raw reports private.

## Final security remediation from 3cf16c70102348c573457f4817206974f9cc2b5a

**Internally tested, independent security review required.** This supersedes
the historical open Gosec counts above for the default Linux amd64 build.
At abff3e25115ffbc79d241280df78285b67fe8e99 the [site review](gosec-review.md)
accounts for all 87 v2.30.0 alerts. Two conditional vulnerabilities corrected
(VEX destination truncation and TLS bypass), 65 unsafe implementations
corrected, 20 reviewed false positives. Also retired Kubernetes client TLS bypass,
bounded credential plugins, and rejected partial or malformed threat data.
See the review for administrator migration requirements and test names.

| Requirement | Evidence on this code revision | Remaining gate and reviewer |
|---|---|---|
| A02, A04, A07, API2, API8, ASVS V6/V11/V12 | TLS rejection, private credential and random nonce regression tests passed. | PKI owner verifies deployed trust and rotation. Security engineering reviews key usage and launcher trust. |
| A05, A10, API4, ASVS V5/V16 | Atomic writes, bounded feeds, command output, overflow, interrupted HTTP response and workbook failure tests passed. | Operations must repeat full catalog memory, storage faults and external recovery exercises. |
| SSDF PW.7, PW.8, RV.1, RV.2 | scripts/check_gosec.sh passed, 178 files, zero Go errors, zero normal findings, 13 exact raw sites including a previously annotated inventory bound. make lint and go test -count=1 -race -p 2 -shuffle=on ./... passed (53 packages). python3 -B -m unittest discover -s scripts passed (18 tests). | Validation runs both passes. Any unresolved alert blocks release. Repository administrator must enforce required checks and restrict review-list changes. Independent assessment remains mandatory. |

These checks do not cover all ASVS requirements or clear any of the 17 external gates.

### Workload, rollback and acceptance checks · 2026-12-14

PR #57 head decf2b4e7b6d336239f7411bc438ef5a68a13e9e passed
`scripts/test_platform.sh docker sustained` and `scripts/test_private_bundle.sh`.
The isolated two-tenant run processed 240 partial jobs with 128 assets per job
in 10.3595 s, 23.17 jobs/s. Worker CPU 6.4596 s, sampled summed worker RSS
43624 KiB, tenant queue p95 181.03 and 180.83 ms, database growth 28614656
bytes, namespace loopback traffic 143266080 bytes. This is assessment processing,
with no full scanner performance or production service level inference.

At 8ca482086e71c4c2263548c4f771010fa74875e3 the following checks passed.
`scripts/check_gosec.sh` reproduced 178 files, zero normal findings and the
same 13 reviewed raw sites. Reviewed the shifted, still length-checked inventory
offset and the unchanged random-nonce call in the modified evidence store.
`make lint`, `go test -count=1 -race -p 2 -shuffle=on ./...` (53 packages)
and `python3 -B -m unittest discover -s scripts` (18 tests) passed.

| Scope | Implemented and internally tested | Remaining acceptance |
|---|---|---|
| Inventory, A08, API4, ASVS V5 | TestOfflineLayers and TestLayerStructure verify a bounded mixed raw and gzip archive. Check all digests, sizes, diff IDs, ordering and type conflicts. Layer deletion now masks descendants and preserves same-layer replacements. | Broader OCI formats and independently collected inventories need lab validation. |
| Engines, A10, API10 | TestImageCoverageAndReplay binds one subject and platform to four engine slots. A missing engine stays unavailable on encrypted cache replay. Feed changes invalidate the affected result. Fixed-image integration requires an incomplete batch and a visible Clair gap. | No live Clair, unrestricted workload execution, independent accuracy or end-to-end performance acceptance. |
| Remediation, A01, API5, ASVS V8 | TestExerciseRollback rejects future, expired, overlong and insufficient approval windows before reservation. Both restoration and inspection must confirm the approved baseline. | Separate runner, independent observation, watchdog, rollout and verified closure pending. |
| Deployment, A02, API8 | test_cluster rejects changed command arguments, readiness scope, exposed credentials and unsafe security contexts. Kustomize render checks passed for job and stream profiles on Kubernetes and OpenShift using synthetic admission status. | Actual admission, UID, storage, egress and runtime controls need site evidence. |

[All 17 administrator decisions](administrator-acceptance.md#one-administrator-handoff-for-the-17-outstanding-gates)
remain open. This revision is suitable only for controlled private evaluation.

PR #57 merged as 9c0bbea9d89be34a3963f7d85086d619bb6eab5a after private
Validation 49227010081 (including Gosec), Worker isolation 49227010454 and
Offline advisory regression 49227010041 passed. Tree
0aab855c90e7f3bd9f5ea064ba6f91c01af4ecde matched the local rehearsal.
Manual rootless Podman was skipped. The fixed inert archive run covered
Trivy, Grype and native matching only.

## Final internal review from af2e0f80d92c84fae64a2d4be18929341401add5

PR #58 merged with that revision after Validation 49228550102,
Worker isolation 49228550116 and Offline advisory regression 49228550240.
Post-merge checks 49230050995, 49230050969 and 49230051007 passed.
Use the [individual dispositions](gosec-review.md) for the independent
review handoff. This is engineering evidence only.

At ec2a810fb66a08501d85a55d7a2a9fc302f6b2dd the development run of
`go mod verify`, `make lint`, `go test -count=1 -shuffle=on -race -p 2 ./...`
(53 packages) and `python3 -B -m unittest discover -s scripts` (18 tests)
passed. After moving the probe validity check past the workspace lock,
`go test -count=2 -race -shuffle=on ./internal/console ./internal/child ./pkg/report`
and `go vet ./internal/console` passed. The restricted sandbox maps root to
65534. The Linux executable tests rejected that unknown owner and passed
on the unmodified host filesystem with root-owned system directories.

| Control scope | Internal evidence and correction | Open check and owner |
|---|---|---|
| API, ACCESS · A01/A07, API1/2/3/5, ASVS V7/V8/V9, CWE-367 | TestLateDecisionAuthorization rejects expired authorization during body read, denied publication and cancelled decisions. TestAuthenticatedAPIBoundaries and TestConsoleTLS exercise real loopback mTLS, role, cross-origin, headers, cross-tenant and attachment controls. | IdP owner tests site rotation and revocation. Independent assessor repeats the endpoint inventory under agreed rules. |
| API, OPS · A06/A09/A10, API4/6, ASVS V2/V16, CWE-770 | TestActorBudget and TestAuthenticatedAPIBoundaries cover per-member concurrency, write limits, shared rotating-key budget, HTTP 429, refill and isolated metrics. | Reliability reviewer tests pre-authentication, distributed limits, load and alert delivery. |
| REPORT, EXPORT · A08, API10 | TestPortfolioSARIF retains logical locations, policy gaps, evidence and reviewed dispositions. TestCurrentConsole checks stale pins against PostgreSQL. | Reporting owner validates actual target CI readers, accessibility and large exports. |
| CI, INPUT · A02/A03/A05, SSDF PW.7/PW.8 | Reproduced the Gosec baseline from a clean git archive. TestProgramDirectoryTrust closes the Linux directory trust gap. Trigger fixed archive regression for collector and portfolio changes. | Independent review of all 13 sites, non-Linux ACLs, container analysis and supply chain qualification remain open. |

### Installed console and build evidence · API, ACCESS, DATA, SUPPLY

PR #59 merged at `21c6a18d6c0a15e89e5f24316350b6da4add230e` after
Validation 49232643729, Worker isolation 49232643769 and Offline advisory
regression 49232643748 passed. On its matching development tree,
`scripts/test_platform.sh docker sustained` processed 240 partial saved
jobs across two tenants at 28.47 jobs/s in the 128-asset trial. This
measures the local job path only. No scanner accuracy conclusion follows.

At `eb9411472213998e04357eff7cf7c4fd058fefbf`, 19 Python tests and
`scripts/test_private_bundle.sh` passed on Linux amd64. Both executable
inventories now identify their own scope. The service inventory previously
used the CLI label. The installer regression now starts the actual
activated binary on loopback with disposable Ed25519 certificates.

* A01/A07, API1/2/3/5/6 and ASVS V7/V8/V9. The installed console rejected
  an unknown enrollment, cross-role and foreign-origin decisions, approval
  by the requester and stale submissions. Reports stayed tenant-scoped.
* A04/A08/A10, API4/8/10 and ASVS V2/V11/V12. The exercise rejected an
  oversized body, duplicate fields and changed ciphertext even with a
  recalculated digest. It restored the two-event history byte for byte and
  refused a replay after restart. Incomplete SARIF stayed incomplete.
* SSDF PS.2 and PW.8. Repeat the offline advisory regression on package
  build changes. An inert fixture cannot validate a production workload.
  The release engineer checks artifact identity. The identity owner, DBA
  and independent security assessor must repeat applicable tests with the
  target IdP, recovery objectives and deployment boundary.

## Evaluation execution update

The [feature register](feature-completion.md) separates source review, native
tool execution on fixed applications, operator staging and independently
qualified results. Console trials cover controlled Java, Node.js and Python
projects and a Kubernetes API test double. The existing image qualification
path remains separate. Real customer project builds, the trial worker image
on a clean evaluator host, a live disposable cluster and independent scanner
closure remain unqualified. Bulk scheduling changes local ledger deadlines only.
No production acceptance decision has changed. All 17 gates remain open.
