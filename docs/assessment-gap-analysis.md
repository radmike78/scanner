# Assessment and remediation audit

Reviewed 2026-12-15 against [main b86c324](https://github.com/radmike78/scanner/commit/b86c3244ebb4b83e21202c5f981289549ab7393e). The table describes that revision **before** the corrections below. The [release matrix](release-readiness.md#integration-roadmap) owns status and sequencing. See the [proposed architecture](governed-remediation.md) for the contracts.

## What was exercised

On Linux amd64 with Go 1.27.5, this Bash command ran 133 top-level tests across eleven packages. Percentages are Go statement coverage for each package in this run. They do not measure scanner accuracy, test completeness or independent review.

```bash
go test -count=1 -cover -json ./pkg/{brief,threat,reach,prioritize,ssvc,remediate,verify,autofix,vex,provenance,assistant}
```

The first run rejected the test subprocess because the sandbox exposed the filesystem root as owned by nobody. The unchanged suite passed with real filesystem ownership. Keep the executable ownership check in place. Podman orchestration tests here mainly use a fake runner. The bounded command test runs a test executable. Neither validates customer containers.

| Package and baseline result | Implemented behavior and a reproducible test | Limit and proposed extension |
|---|---|---|
| [brief](../pkg/brief/brief.go) · 9 passed · 80.0% | `Build` combines CVSS v3/v4 conditions, CWE, runtime, mission and workload impact. `TestConditionsReadV4` and `TestStaticAbsenceIsANoWithTheRightJustification` exercise both ends. | Five narrative verdicts mix likelihood with applicability. A “yes” cannot by itself confirm exploitation. Attach scoped predicate evidence and distinguish actual incidents from local preconditions. |
| [threat](../pkg/threat/threat.go) · 10 · 80.8% | `Load`, `Apply` and `States` handle KEV, due dates and EPSS. `TestOneSourceFailingDoesNotLoseTheOther` checks partial input. | Change hashes use CVE membership and rounded scores. They cannot authenticate source bytes or detect every due-date edit. Preserve raw digest, issuer, source date, expiry and separate missing from measured zero. |
| [reach](../pkg/reach/reach.go) · 6 · 93.0% | `Check` checks linked Go function tables, vendored symbols and existing VEX. `TestAnUnreadableTableIsUnknownNeverAbsent` covers unreadable data. | Presence cannot prove a call. Empty binary links could produce absence. Require a complete digest-scoped binary inventory and advisory symbol coverage, including partial or unsupported builds. |
| [prioritize](../pkg/prioritize/prioritize.go) · 13 · 71.7% | `TargetFor` resolves graph exposure and shared namespaces. `Score` combines exploit, reach, exposure and impact factors. `TestKEVWithRuntimeUseIsAlwaysActNow` checks a policy override. | Missing fixes could reduce urgency. `TrustVEX` consumes supplied statements without authenticating their publisher here. Keep urgency separate from the response and validate trust upstream. |
| [ssvc](../pkg/ssvc/ssvc.go) · 5 · 66.7% | `Decide` records sources and assumptions. `TestTheTableIsCISAsTable` checks 36 rows of the bundled CISA Coordinator v2.0.3 CSV. | An inferred value or assumed mission can change a decision. Preserve the table digest, assumptions and operator-confirmed mission per revision. Rerun all rows on policy updates. |
| [remediate](../pkg/remediate/remediate.go) · 15 · 88.7% | `Plan` ranks package, base, runtime and OS changes, removal, containment and acceptance. `TestRemovedSymbolsThatAreActuallyCalledStayBreaking` exercises compatibility analysis. | Candidate facts are optional. An unchanged SONAME or same-stream flag cannot prove support or behavior. Bind each option to a source, signed inputs, resulting artifact, support status and rollback plan. |
| [verify](../pkg/verify/verify.go) · 39 · 79.4% | `Run` checks rootless Podman by default, exact package versions, startup, optional smoke and baseline, bounded output and cleanup. `TestExactPackageEvidence` and `TestBoundedCommand` exercise integrity. | A candidate can report its own version. Missing smoke can yield warnings. Local network/rootful options and caller-defined tests must be excluded from the managed worker. Require independent rescans, suite identity and restored state. |
| [autofix](../pkg/autofix/autofix.go) · 13 · 84.9% | `Evaluate`, `Propose` and `Limit` gate a Containerfile proposal on rebase comparison and evidence. `TestRollbackPinsTheExactArtifactThatWasRunning` checks the rollback reference. | The default gate allows warnings and optional baseline. A policy can allow an unproven proposal. Preserve draft semantics only. A rollback pointer cannot demonstrate recovery. |
| [vex](../pkg/vex/vex.go) · 10 · 74.2% | `Emit` produces OpenVEX statements. `TestNoNotAffectedClaimFromThinOrDirtyEvidence` and `TestVendorStatementsArePassedThroughNotReauthored` cover scope. | A clean observation window (default 30 days) can support a local non-use claim. Treat this as bounded evidence in governed review. Require current product applicability and trust before any exclusion. |
| [provenance](../pkg/provenance/provenance.go) · 4 · 58.3% | `Check` discovers image tags, referrers and BuildKit attestations. `TestVerificationUsesCosignWithThePolicy` checks verification arguments through a test runner. | Discovery, image signature verification and trusted build predicates are distinct. Validate the exact subject, authorized issuer, builder, inputs, policy and revocation. Require live registry and disconnected trust tests. |
| [assistant](../pkg/assistant/assistant.go) · 9 · 77.8% | `Build` ranks, caps (default 50), excludes secret findings and marks untrusted text. [Tools](../pkg/assistant/tools.go) defines seven read-only schemas. `TestAssistantToolsAreReadOnly` checks declarations. | A schema and prompt cannot enforce access, citations or model privacy. The question is copied verbatim. Require a tenant-bound broker, redaction, validated references and deterministic fallback. |

## Where the pieces meet

- [CLI analysis](../cmd/krino/analyse.go) calls reachability and provenance. [CLI plan](../cmd/krino/plan.go) and [CLI commands](../cmd/krino/main.go) consume correlation, scoring, verification, assistant packs and VEX. These entry points do not all gather the same evidence.
- [Portfolio ranking](../pkg/report/risk.go) uses observation context and explicit urgency triggers. [Plan construction](../pkg/plan/plan.go) uses SSVC and [urgent deadlines](../pkg/urgent/urgent.go). These have distinct meanings. Preserve both upstream answers and show their reasons when they differ. A score threshold, SSVC outcome and report label are not interchangeable.
- [Coverage verification](../pkg/report/coverage_policy.go) establishes independent expected runs, signature and freshness before filtering. [Consensus](../pkg/consensus/consensus.go) explains observations. Neither proves detection accuracy. The [fixed comparison](clair-evaluation.md#parallel-image-comparison) exercises real processes with one shared fictional rule.
- [Test orders](../internal/console/candidate.go) and [lab exercise](../internal/console/exercise.go) already bind a checkpoint, candidate, independent signatures, test logs and restoration claims. `TestCandidateEvidence` and `TestExerciseRollback` exercise the verifier and client. A runner boolean does not identify suites. [Ledger closure](../internal/console/lifecycle.go) reviews an evidence hash. It does not independently measure deployed state.
- [Local summaries](../pkg/verify/record.go) intentionally exclude raw logs. `plan.EvidenceID` hashes asset, finding, package, version and base reference. Keep this lookup separate from signed artifact, environment and suite identity. Never reinterpret historical entries as stronger evidence.

## First implementation change for review

The code commit `8b8bb7978a4dd82938b0b6f4766cdd9d85c1bf36` addresses defects found during this audit. The first three regression cases failed against the baseline. A fourth covers the exposed EPSS threshold.

| Regression | Required result |
|---|---|
| `reach.TestMissingBinaryLocationsCannotProveAbsence` | Missing binary links return unknown without generating a new VEX exclusion. |
| `prioritize.TestUrgencySurvivesMissingFix` | Keep urgent action and numeric score across deferred, unavailable and refused fixes. Explain mitigation, including KEV overrides. |
| `plan.TestUnfixedUrgencySurvivesWatchGrouping` | One urgent member keeps a shared mitigation out of the watchlist. Preserve the SSVC result and honor the earlier deadline. |
| `prioritize.TestFastLaneWithoutFixRetainsPriorityAtEPSSThreshold` | Preserve the original score bucket at the default internet-facing EPSS threshold, even for observed non-use. |

Review the diff separately from the design. Existing nonurgent monitoring, VEX policy, contested-match review, proposal-only autofix and manual release controls remain. Review prior exclusions with missing binary links and recompute affected plans from retained evidence. This patch does not rewrite stored decisions. No database migration, new dependency, scanner service, model call, provider connection or deployment capability is included.
