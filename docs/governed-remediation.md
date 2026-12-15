# From an assessment to a reviewed change

**Proposed architecture for review.** The [package audit](assessment-gap-analysis.md) describes current behavior. The [release matrix](release-readiness.md#integration-roadmap) owns implementation status and dependencies. The first delivery dependency is real, independently evaluated scanner coverage. No part of this design grants merge, rollout or production remediation authority.

## One path through the existing platform

A reviewer should be able to answer four questions from one finding. Which deployment is affected? Why is it urgent? Which change could reduce the risk? What exactly was tested and restored?

```mermaid
flowchart TD
    A[Authorized assessment or import] --> B[Inventory and original engine reports]
    B --> C[Scope, coverage and provenance checks]
    C --> D[Finding, context and impact decision]
    D --> E[Ranked remediation options]
    E --> F[Independent lab approval]
    F --> G[Disposable build and test environment]
    G --> H[Independent rescan and recovery evidence]
    H --> I[Human review and change record]
    I -. external operator evidence .-> J[Post-change assessment and closure review]
    C --> R[Reports and scoped evidence view]
    D --> R
    E --> R
    H --> R
    J --> R
    R --> K[Optional read-only explanation]
```

The control plane schedules and records decisions. It does not hold production write credentials. Reuse [platform storage](platform-storage.md), tenant jobs, leases and review checkpoints. Keep artifacts in a tenant-isolated immutable store with retention and legal holds. Store references, signatures and decisions in the same tenant transaction as the job transition. Authorize every lookup by tenant and current subject access, even on cache hits. A digest is an identifier, never a read capability.

Keep CLI and disconnected operation. File-backed review uses the same pure Go checks, approved trust roots and versioned policies. A local file alone cannot establish independent approval. Keep `krino.snapshot/v1`, `krino.coverage/v1`, existing test orders and receipts readable. Introduce new versioned records alongside them only after review. Unknown critical versions fail closed. Never upgrade old claims by filling missing fields with defaults.

### Scanner boundary

These requirements describe the target. See the [single S0 status and evidence record](release-readiness.md#s0-image-integrity-and-private-benchmark)
and [evaluation limits](s0-acceptance.md). A verified local package inventory
cannot establish independent engine coverage. The offline signature binds
reviewable bytes and leaves execution, inventory completeness and advisory
authenticity with the authorized producer and independent reviewers.

- Reuse asset inventory, [image task scheduling](../internal/evidencebatch/adaptive_linux.go), [ingestion](../pkg/ingest), [consensus](../pkg/consensus/consensus.go), [coverage checks](../pkg/report/coverage_policy.go) and portfolio history. Capture one immutable platform manifest and retain the parent index digest when present. Record the inventory digest and any engine-specific extraction differences.
- Preserve native Krino, Trivy, Grype and Clair as independent runs. Schedule concurrent work within measured budgets. Show actual overlap, throttling, cancellation, retries and unavailable engines. A sequential fallback cannot satisfy a concurrent trial. Scope reusable results to tenant, artifact, platform, engine build, configuration, inventory and validated feed identities. Recheck freshness and authorization on read.
- Build expected coverage from independent policy before display filters. Retain observed aliases, source report hashes, versions, rule/feed lineage, failures and unassessed components. One source can be correct. Shared upstream data weakens independence. Neither disagreement nor silence establishes a false positive. Require a separate signed disposition with reason, scope and expiry. A configuration finding needs its rule evidence, independent of CVE votes.
- Keep synthetic, imported, locally measured and independently assessed origins visible on every derived object. A signature authenticates a statement, not its correctness. The fixed Podman comparison cannot enter a live acceptance or production review path.

## Evidence and exploitability

Proposed records are typed data, never commands. Reuse finding and asset identifiers rather than introducing another vulnerability catalogue.

| Record | Minimum fields and invariant |
|---|---|
| Subject | Tenant, application, workload and deployment revision, immutable artifact and platform, inventory digest, component identifier, version and installation location, advisory ID and aliases. Distinguish multiple copies. A tag or host name alone is insufficient. |
| Evidence | Subject, predicate, observed value or explicit unknown, source and collection method, artifact/report SHA-256, collector build, identity and signature status, feed lineage and issue time, observation interval, coverage and losses, captured and received times, expiry and evidence references. Separate observed, imported, inferred and attested values. |
| Decision | Subject, policy and SSVC table digests, input evidence digests, evaluation time, state, confidence and reasons, satisfied, blocked and unknown conditions, impact, outstanding conflicts, owner, deadline and recheck triggers. Preserve the previous decision. |

Verify issuer, role, scope, payload integrity and trusted time before evaluation. A fact is current only while the deployment still matches and the evaluation instant is earlier than the earliest applicable source expiry, policy expiry and capture plus policy maximum age. Enforce source issue-age separately so a fresh download cannot renew stale intelligence. Missing required dates, future observations, time uncertainty, key revocation, replay and coverage loss invalidate the affected claim. Keep historical evidence, mark gaps and request reassessment. Never silently remove a previously urgent item when evidence expires.

Use [threat](../pkg/threat/threat.go) for KEV and 30-day EPSS, SSVC for decision inputs, [reach](../pkg/reach/reach.go) for Go symbol evidence, and [brief](../pkg/brief/brief.go) for conditions and impact. Treat global exploitation, local feasibility and an observed local incident as separate fields. No exploit generation, execution or probing is required. Use only authorized inventory, configuration, passive telemetry, signed advisories and independently reviewed evidence.

### State selection

Evaluate in table order for the exact subject at a stated time. Reject mismatched evidence before comparing it. Material contradictions between credible claims or missing subject identity produce **unknown** and an adjudication task. Retain positive danger signals and their deadlines during review. Do not translate legacy verdicts by name.

| State | Evidence needed | Example or boundary |
|---|---|---|
| Not affected | Current trusted product-specific exclusion, verified fixed/backported build, or conclusive absence of vulnerable code with complete scope. | A signed vendor release statement covers this exact package build. A version string, non-detection or an unverified VEX file alone cannot qualify. |
| Unreachable | Affected code exists. Complete current evidence rules out every relevant execution or access path for this deployment. | A verified disabled feature excludes the only affected path. Invalidate on any policy, route, feature or identity change. A quiet observation window is insufficient. |
| Confirmed | Affected code and all necessary local conditions are independently established, or an independently validated incident is tied to this revision. | Report “conditions confirmed” separately from “incident observed”. KEV, a process start or a listening port alone satisfies neither. |
| Conditional | Applicability is established and the remaining necessary condition is explicit and contingent. | A prerequisite role is needed and its assignment is unverified. Identify what to check. If all paths are conclusively excluded, use unreachable. |
| Potential | Credible affected-component evidence exists but the local path or prerequisite model is incomplete. | The linked version matches and deployment telemetry is absent. No local exploitation claim. |
| Unknown | No reliable match, unsupported analysis, insufficient scope, or a material unresolved contradiction. | A stale exclusion with no current applicability evidence requires review. An absent feed, component list or mapping cannot yield a pass. |

Confidence concerns the decision's supporting evidence. **High** requires complete current authoritative or independently verified support for decisive predicates. **Medium** covers direct but incomplete observations. **Low** denotes an inference, attestation alone or unresolved gaps. Use the weakest decisive link. Only high confidence can establish confirmed, unreachable or not affected. Otherwise fall back to conditional, potential or unknown as justified. Multiple consumers of one advisory count as one lineage. Record validity, evidence quality and conflicts independently of severity.

### Business impact and response

1. Preserve original severity, CVSS vector, EPSS date and value, KEV and deadline, SSVC decision and assumptions, numeric score and portfolio priority. Distinguish an EPSS value of zero from missing input. Never invent CVSS for a configuration issue.
2. Record effective exposure, required attacker privileges and interaction separately from process privileges, service account permissions, host namespaces and accessible data. Bind owner-declared criticality, confidentiality, integrity, availability, safety, recovery objectives and dependent applications to dated sources. Traverse only tenant-authorized dependency edges with a visited set and depth/size budgets. Count distinct workloads and applications once. Mark truncation or missing inventory as unknown impact.
3. Derive impact from the highest supported consequence across directly affected and verified downstream services. Critical covers safety, mission-critical loss or broad sensitive-data compromise. High covers privileged or multi-service compromise or a breached service objective. Moderate covers bounded service disruption. Low requires evidence of containment and minor loss. Show unknown dimensions and the highest supported floor. Missing context cannot justify low impact.
4. Show inherent and residual impact separately. Give a compensating control credit only for the paths it demonstrably covers, with owner, verification method, evidence, expiry and monitoring. Never suppress the underlying finding because a mitigation exists. Reopen on drift, expiry, control failure or new contrary evidence.
5. Preserve the strongest applicable urgency and earliest deadline across [scoring](../pkg/prioritize/prioritize.go), [urgent](../pkg/urgent/urgent.go), SSVC, [portfolio ranking](../pkg/report/risk.go) and site policy. Display each reason and any conflicts. Require human adjudication for an exclusion. Missing fixes change the response to containment, exposure reduction or time-bound risk review. They never make urgent work less urgent. Keep change risk and test cost separate from vulnerability risk.

For example, an exposed payment service with an affected library, a KEV listing, unknown runtime path and a critical downstream dependency can be **potential**, **critical impact**, **urgent** and **no vendor fix** at once. The owner receives a containment task with the original deadline. A new policy restricting exposure prompts a recheck. Neither a policy change nor a clean scan by one engine closes the task.

## One candidate per proposed change

Extend [remediate.Candidate and Option](../pkg/remediate/remediate.go) with a versioned review envelope. Use [plan](../pkg/plan/plan.go) and portfolio coordination to group equivalent actions across workloads. Keep per-deployment decisions and approvals. Count distinct advisory identities separately from affected instances. Never add counts from overlapping options or treat an estimated benefit as a verified closure.

| Candidate section | Proposed contents |
|---|---|
| Identity | Tenant, immutable plan revision, finding and decision references, authorized subjects, baseline digest, platform, prior candidate and supersession reason. |
| Change | Kind, origin, source revision, exact package and target constraints, patch or configuration diff digest, dependency graph and lock digest, expected effects and prerequisites. No executable text from the model or provider. |
| Support | Vendor advisory, supported product stream, evidence of backport, support expiry, provider identity, signature, entitlement, license and internal maintainer. Explicit unknown and unsupported states. |
| Risk and benefit | Existing compatibility reasons, ABI and API changes, removed symbols, new dependencies and findings, reboot, downtime, data migration, service dependencies, expected risk reduction, uncertainty and operational cost. |
| Assurance | Exact built artifact, configuration and SBOM digests, provenance, required suite policy, test environment, rollback artifact and state snapshot, restore plan, owner and expiry. Unknown output digest is allowed only in a design draft. |

Hash the exact immutable, schema-versioned proposal bytes. Bind subsequent builds by signed linkage to that proposal. A testable candidate revision includes the output digest. A change to any subject, output, input, suite, policy or scope invalidates dependent approvals. Keep mutable workflow state outside the hashed bytes.

| Change family | Eligibility and validation |
|---|---|
| Vendor patch or supported backport | Prefer the supported channel and exact vendor package release. Check distro epoch, stream, architecture and signed errata. Verify patch applicability independently of upstream version numbers. |
| Upgrade, base rebase or dependency change | Pin the resulting manifest or lockfile, include transitive changes and runtime drift, compare interfaces and new findings with [rebase](../pkg/rebase/rebase.go). Preserve reviewed removal options and validate consumers. |
| Custom source backport | Only with licensed source and modification rights, approved upstream fix, reproducible source/build provenance, named engineering owner, independent code review, full regression coverage and explicit support/maintenance decision. Block on ambiguity, unsupported toolchain or absent rollback. Never label a custom build vendor-supported without vendor evidence. |
| Configuration mitigation | Bind the before/after configuration and workload digest. Show residual risk, operational side effects, expiry and revert plan. A mitigation can be verified while the vulnerability remains open. |
| External provider | Provider is an origin for one of the above changes. Apply identical gates regardless of supplier. Risk acceptance is a separate ledger event with an independent approver and expiry. |

A future provider adapter may describe capabilities, receive a minimal authorized request and return signed proposal metadata and content digests. Bind request ID, tenant, baseline, provider identity, supported versions, expiry and response signature. Resolve content only through a trusted, size-bounded staging service. Reject redirects, unsolicited callbacks, mismatched subjects and replay. No source upload by default, no provider scripts, no direct staging-to-production path. **Lightwell is unverified and disabled.** Require an authorized interface specification, sandbox, contract, data handling terms, trust anchors and support review before designing a concrete adapter. No API shape or partnership is assumed.

## Patch assurance

Extend [verification](../pkg/verify/verify.go) and [signed lab evidence](assessment-console.md#isolated-candidate-orders-and-rollback-evidence). Keep the v1 verifier's independent policy, distinct keys and four distinct complete candidate reports with zero findings. Do not reinterpret a v1 `tests_passed` boolean, an exception, a proposal or a local pass as a suite result. Additional requirements are conjunctive.

**Test contract.** Before execution, a change authority approves the exact candidate and an independently managed suite manifest. Its digest covers suite ID and version, mandatory cases, test code, runner image, environment, fixtures, dependency locks, thresholds, repetitions, timeout and policy. Select requirements from the workload and change profile. A candidate or its supplier cannot define its own pass criteria. A missing profile, unknown suite or empty required set blocks review.

| Check | Required observations and failure examples |
|---|---|
| Before and after | Independent assessor verifies baseline and candidate digests, platform, inventory, feed, configuration, engine versions, coverage and original reports. Compare the same approved feed set and scope. If intelligence changes, reassess both. A disappeared package with incomplete inventory is inconclusive. |
| Functional | Replay approved business invariants and compare expected outputs. Treat smoke-only coverage and skipped mandatory cases as gaps. |
| Integration | Exercise allowed dependencies with isolated fixtures, protocol versions, migrations and data integrity checks. Reject incompatible consumers. |
| API | Compare schemas, authorization, status and error contracts. Block a newly allowed cross-role or cross-tenant operation. |
| Performance | Compare repeated matched workloads against predeclared latency, throughput, CPU and peak memory budgets. Record sample counts and uncertainty. Insufficient comparable samples are inconclusive. |
| Security | Verify signatures, SBOM delta, configuration and privilege differences, secret hygiene and regression controls. Require assessor review of new findings and detection gaps. No uncontrolled exploit execution. |
| Recovery | Restore the immutable baseline plus configuration and data in the lab, then independently inspect digest, health and invariants within approved recovery budgets. A lost response requires reconciliation. A successful API response alone proves nothing about restored data. |

**Result contract.** Each signed receipt binds schema, tenant, assessment, order hash, single-use trial ID, proposal and candidate hashes, before/after artifact and configuration digests, platform, suite manifest and policy hashes, runner and signer identities, start and finish, case results, evidence and log hashes, before/after assessment hashes, restore observation and expiry. Record each attempt, including aborted work. Sign exact bounded bytes with separate trust roots for runner and assessor. Reject duplicate keys, unknown critical fields, malformed or all-zero hashes, scope substitution, reused report hashes, revoked keys, future timestamps and replay. Verify retained bytes before relying on references.

**Evaluation rule.** Compute the denominator from approved policy. Join by suite and case, never by name alone. Preserve `pass`, `fail`, `warning`, `missing`, `skipped`, `error`, `inconclusive` and `not applicable` separately. Only policy can designate optional or inapplicable tests, with a signed scope and reason before testing. Every required case must have exactly one valid final pass in the approved trial. Retain earlier failures and require reviewer disposition for retries. Missing, ambiguous, expired or non-passing required evidence blocks eligibility, including for any future automated promotion. Display optional gaps too. Unconfirmed recovery quarantines the trial. Even complete evidence yields **eligible for independent review** only. Automatic promotion remains prohibited in all states.

**Closure rule.** A removed finding is a candidate outcome. Human closure, verified lab outcome, verified mitigation and independently verified deployed correction have separate labels. Require a subsequent authorized post-change measurement of the exact rollout scope and digest, trusted complete coverage, no recurrence, healthy services and independent closure review. A rollback, new contrary evidence or expired mitigation reopens review and preserves the original history.

## Isolated worker and approvals

Reuse the leased [platform jobs](platform-storage.md) and [console lifecycle](../internal/console/lifecycle.go). Keep the lab client in [exercise.go](../internal/console/exercise.go). The production-quality isolated executor and watchdog are outstanding. The following are required boundaries for that executor.

1. **Request.** An analyst records the owner, findings, change, baseline, candidate, resource limits, rollback plan and environment. A different authorized approver reviews the test request. Require a current external ledger checkpoint. A separate change authority countersigns the exact trial scope and suite set. Keep the existing 24-hour maximum order lifetime and leave enough time for recovery. Revalidate roles, revocations and checkpoint on dispatch.
2. **Stage.** An admission service checks artifact signatures, provenance, content hashes, architecture, support and budgets before staging. Use short-lived, audience-bound credentials and read-only authorized mirrors. Pass only verified read-only artifacts into the execution boundary. No model-generated arguments, credentials in images, host paths, host runtime sockets or shared writable caches.
3. **Execute.** Atomically consume the authorization once per tenant and trial. A lease does not renew approval. Use a fresh non-root sandbox or disposable VM on a dedicated lab host. Separate build, test and assessor identities. No rootful override, privilege escalation, host namespaces or service-account token. Require dropped capabilities, seccomp, SELinux where applicable, read-only root, limited scratch, output, file descriptors, CPU, memory, PIDs, time and concurrency. Deny network by default, including metadata and production destinations. Only a preapproved isolated fixture network may be granted for integration tests. If confinement cannot be enforced, refuse dispatch.
4. **Recover.** Persist the reservation, candidate transition and recovery obligation before each side effect. On timeout, cancellation, worker death, lease loss or ambiguous reply, fence the old lease. Reconcile state before retry. Retry bounded read-only checks only. An independent lab watchdog restores the baseline even if the caller dies. The existing client reserves 45 seconds for testing and 32 for recovery. Longer suites require a reviewed versioned contract. Never silently extend a permit. Quarantine and alert on uncertain restoration. Preserve evidence, revoke credentials and destroy disposable resources.
5. **Review.** Separate runner and independent assessor signatures from analyst, approver and change authority. Recheck the checkpoint, full test policy and current trust at review. Record rejections and attributable, expiring exceptions. No exception converts missing tests into passes. No worker has a merge token, deployment role, signing root or cross-tenant database access.
6. **Govern deployment.** The proposed Deploy view exports a read-only handoff for a separately authorized human change process. Require distinct release authority, approved destination and window, canary scope, stop criteria, rollback owner and independently collected post-change evidence. The customer operates rollout and rollback outside Krino. A lab test permit, ticket, AI suggestion or merged source change conveys no deployment authority. No automatic merges, production writes or deployment webhooks.

## Optional AI assistance

Keep the Go decisions authoritative and the [assistant pack](assistant.md) useful without a model. A proposed explanation broker may summarize evidence, compare candidate trade-offs, highlight missing tests and draft reviewer questions. It cannot decide exploitability, fabricate ratings or fixes, grant exceptions, author executable patches, dispatch work or write any state.

- Default to deterministic local explanations. External inference requires a tenant administrator's explicit provider approval, data classification, residency, logging, retention and no-training terms. Disable egress in disconnected mode. Do not send raw source, artifacts, logs, secrets, credentials or unrestricted user questions.
- On each query and tool call resolve the authenticated tenant, role and current subject permissions server-side. Use only existing read-only schemas with bounded result counts, context bytes, time and cost. Treat retrieved text, user input and tool responses as untrusted. No arbitrary file, URL or command tools.
- Pass typed decisions and opaque citations. Validate the response schema, cited subject, digest, field values and freshness against the caller's authorized pack. Render factual fields directly from Go. Reject unsupported claims, fabricated entities, instruction-bearing output and unresolved citations. Escape rendered text. On denial, timeout or uncertainty return the deterministic explanation with gaps.
- Audit provider/model revision, prompt template hash, context hash, policy, citation IDs and validation result without raw prompts or secrets. Test malicious advisory text, changed permissions, prompt leakage, invented CVSS values and offline fallback. Disable inference completely in regression runs and require identical decisions.

## Proposed user journey

Retain **What are you looking to do?**, the comprehensive default, four task cards, themes and current assessment history. Use a contextual six-step path inside a selected assessment. Keep Integrations and settings secondary. A persistent status strip names origin, observed time, critical risks and coverage gaps. Every stage links back to the same subject and original evidence.

| Stage | First view and main action | Details on demand |
|---|---|---|
| Assess | Choose a workload, scope and authorized input. Show supported checks, unavailable prerequisites, progress and cancellation. | Show engine versions, feed age, overlap, errors and original hashes. Label the fixed evaluation synthetic. |
| Prioritize | Put urgent decisions, reasons, due dates and confidence first. | Show conditions, disputed observations, SSVC assumptions, dependencies, controls and cited optional explanations. |
| Remediate | Compare shared actions, affected workloads, owner, expected benefit and change risk. | Show support, compatibility, alternatives, residual risk, exception expiry and approval history. |
| Validate | Show required cases passed out of required total plus blockers and restore status. | Compare baseline and candidate, exact suite revision, independent evidence, retries and missing coverage. |
| Deploy | Show “External change control required”. Display the reviewed handoff only when authorized. | Show independent approval, operator-reported state, measured rollout scope, rollback record and closure review. No apply or merge button. |
| Reports | Summarize decisions, open risks, gaps and overdue actions. | Reuse existing exports and technical evidence. Include origins, decision revisions, human attestations and verification boundaries. |

These are proposed interactions. Keep unavailable steps visibly disabled with prerequisites and a safe next action. Preserve analyst/reviewer boundaries on the server as well as in the UI. Check keyboard order, screen-reader status announcements, focus return, contrast, 390/820/1440-pixel layouts and a route back to the existing workflow.

## Licensing and support review

[Apache-2.0](../LICENSE) stays unchanged. No new dependency, model, feed or provider is bundled. Apply the [third-party policy](third-party-integration-policy.md) before any acquisition or redistribution.

- Engineering and counsel must review version-specific Trivy, Grype, Clair, Cosign, Go dependencies, PostgreSQL and base image notices, SBOMs, source obligations, trademarks and publisher verification. Tool licenses do not establish rights to redistribute advisory databases, SSVC tables, vendor errata, restricted benchmarks or offline mirrors.
- Procurement must confirm vendor support matrices, patch entitlement, EOL dates, subscription and redistribution terms for each product stream. A custom build may invalidate support. Require written vendor confirmation or label support unknown or unsupported and block unsupported release paths.
- Counsel must review third-party patch provenance, patent and copyright terms, source and binary redistribution, modification rights and maintenance obligations. A provider boundary does not waive copyleft. Require separate privacy, indemnity, incident response, retention and support review for Lightwell and any inference provider. No license clearance or certification is implied.

## Engineering after scanner acceptance

**Proposed only.** S0 comes first. These contracts confer no execution, merge, disclosure or deployment authority. Use the [single readiness matrix](release-readiness.md#future-engineering-gates) for dependencies and approval evidence.

1. **Intake and disclosure.** A security owner triages defensive review observations or privately reported issues. Record scope, affected upstream and downstream versions, evidence restrictions, embargo, contact, disclosure owner and review date. Keep embargoed findings, code and patches out of public CI, public tickets and model prompts. Require maintainer and legal approval for coordinated vulnerability disclosure or an upstream contribution. Proactive defensive discovery needs a separate authorized review charter. No exploit runner is proposed.
2. **Candidate generation.** Prefer a supported vendor update. A human maintainer may request security backport engineering for a licensed source revision and supported branch, with a documented upstream fix, minimal change rationale, compatibility constraints, owner and sunset. Optional AI-assisted source-code patch generation produces an untrusted diff and citations. The read-only assistant has no job identity. The patch service has a separate queue and sandbox with read-only approved inputs, ephemeral output, bounded resources, no production credentials, no network by default, no signing or merge rights and no ability to choose or alter tests. Reject unrelated file changes, policy edits, generated test substitutions and unapproved dependencies. Optional Lightwell or other authorized providers use the same intake contract after licensing, signer, entitlement and revocation review.
3. **Build and catalog.** Independent builders pin source, diff, toolchain, dependency mirror, build recipe and environment digests. Compare package bytes across two clean builds and retain both attestations, SBOM, license analysis, support decision and independent review. Quarantine differences. A separate signing role publishes a tenant-authorized, content-addressed catalog entry only after the required assurance reviews. Include the immutable candidate revision, platform, ABI, applicable versions, test record digests, expiry, supersession and signed revocations. Check trust, freshness and rollback protection on every use including offline import. Index reusable remediation knowledge by those constraints. A compatibility match suggests a candidate. It cannot carry forward another deployment's approval.
4. **Independent assurance.** The test authority selects signed application-specific functional and security suites independently of the patch author. Bind results to both immutable builds and the environment. Include API, failure recovery, performance, infrastructure upgrade and rollback checks. For AI workloads include accelerator and driver compatibility, approved model provenance, inference quality and latency limits. Require a fresh local compatibility decision after any configuration or dependency change. Preserve failed attempts.
5. **Temporary protection.** Represent vendor-neutral virtual patching as a scoped mitigation proposal with supported enforcement point, expected coverage, side effects, compensating evidence, expiry, removal plan and rollback owner. Require independent testing, operator approval and reassessment. Keep the underlying finding, fix deadline and residual risk open. Reopen mitigation review on expiry or loss of protection.
6. **Change authority.** Only the independent production change owner may approve a separately scoped rollout. Require a signed artifact, immutable targets, limited wave, health criteria, stop conditions, rollback rehearsal and post-change evidence. No service here has production write credentials. Future policy-driven automatic deployment is disabled and has no execution path. It would require a new independent authorization, reviewed scope and change policy, safety and revocation tests, emergency stop, audited overrides and an explicit separate release decision. No automatic merging.

## Current review and lab boundary

The portfolio now supplies three deterministic finding perspectives. An observation's optional `context.advisory_evidence` requires a bounded `evidence_ref` and an RFC3339 `observed_at` no later than capture. Optional inputs are a CWE identifier, canonical base-only `cvss_vector` for 3.0, 3.1 or 4.0, reported `maturity` (unknown, proof_of_concept, functional, in_the_wild), `function_use` (observed or not_observed), local `incident` (suspected or reported), a compensating `control` description and reported `fix_path` (vendor_patch, vendor_backport, upgrade, mitigation or unsupported). Supply `cwe` in the form CWE-79. Omit unsubstantiated fields. Conflicting vectors or classes remain unresolved. The class explanation describes possible consequences. It cannot establish a local compromise. Neither a missing fix nor a control description discounts urgency.

For private, offline assistant context, use the same signed snapshot, key and coverage policy as the report command. Choose the zero-based index in that exact portfolio and scope. Treat even signed text as untrusted input. Output contains identifiers and should stay private.

```sh
krino report --snapshot snapshot.json --snapshot-signature snapshot.sig \
  --snapshot-key producer.pem --coverage-policy coverage.json \
  --format assistant --finding-index 0
```

The bounded assistant export includes up to 16 observation citations, omitted count and coverage. It makes no model requests. Check the result code and policy gaps. A signature authenticates a claim. An independent authority must establish accuracy, vendor support, freshness and applicability before a change.

Add an optional asset-level `maintenance` object to the reviewed snapshot. Its fields are `owner`, RFC3339 `window_start` and `window_end`, `restart` (none, service, reboot or unknown), `rollback_ref` and boolean `redundant`. Missing redundancy is treated conservatively. Use `review_after` for prerequisites. The planner groups exact components, current versions and proposed changes within one review wave. It intersects windows, surfaces conflicts and missing information, and preserves urgency independently from disruption. A wave is a review order, never an execution schedule. Dates reflect the captured assessment. Recheck windows, owner decisions, exceptions and recovery before any work. The dashboard ledger remains the human review record. Incident signals put the ordinary review flow on hold. Human closure remains distinct from independent proof.

The [Linux preflight provider](../deploy/automation/README.md) is a separate, one-use read-only request. A provider receives a constrained lab image ID and typed package versions. It receives no production authority or scanner secrets. The approval is independent of the assessment signer. Local receipts do not close findings.

Future runner and controller adapters must keep policy and evidence in Krino. Use reviewed template identifiers and scoped credentials for AWX and AAP. Reuse controller approvals, cancellation and audit events. Require immutable image rebuilds for containers, GitOps review for desired state, and approved lifecycle APIs for vendor-managed infrastructure. No controller, GitOps, cloud, AI patching or remote package execution is enabled. Live four-engine acceptance, applicability validation and configuration rule review take precedence over enabling mutations.
