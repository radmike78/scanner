# ADR 002 · Bind assurance to a candidate revision and approved suites

**Proposed · 2026-12-15 · Application owner, QA and supply-chain review**

## Context

The current plan lookup, proposal gate and verified lab receipt answer different questions. A version, tag or single tests-passed flag cannot identify which code and test cases ran. External suppliers introduce additional trust and support dependencies.

## Decision

Wrap existing remediation options in the [candidate contract](../governed-remediation.md#one-candidate-per-proposed-change). Use a separately approved test manifest and signed result references for exact baseline, candidate, environment and trial. Keep independent before/after scanner and recovery observations. Validate coverage against the approved manifest before any UI filter. Require the existing checks plus the new gates. Never reinterpret v1 signatures over new bytes.

## Alternatives and consequences

Reusing the local evidence ID alone permits ambiguity across builds. Separate pipelines per supplier would create inconsistent proof requirements. One common policy requires extra evidence storage and repeated testing after a build, suite or policy change. Retain older reports as historical claims and queue reassessment when a required proof is missing.

## Review test

Change a dependency lock, suite threshold, architecture, signer, restored digest or report hash one at a time. Reusing the old approval must fail in every case. Omit one required case from a passing report. The summary must show the gap and block eligibility. A complete outcome permits review only.
